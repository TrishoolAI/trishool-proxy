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
        tcb_statuses: vec!["UpToDate".into()],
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
    /// The next proved box is rebuilt right after its proof: the proof the proxy holds is stale.
    /// (Answers here carry no receipt, so the proxy re-proves after each one anyway.)
    rebuild_after_proof_once: AtomicBool,
    /// After an e2e_open_failed, the gateway offers the failing box last (it routes elsewhere).
    reroute_on_open_failed: AtomicBool,
    /// Operator-attested (non-TEE) boxes: they answer with the box key's signature, not a quote.
    operator_boxes: Mutex<HashSet<String>>,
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
    /// The signed receipt's served label says operator-attested, whatever the proof was.
    receipt_says_operator: AtomicBool,
    /// The stream breaks: a `failed` line with this code after the first piece.
    stream_fails_with: Mutex<Option<String>>,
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

async fn gw_route(State(gw): State<Arc<Gw>>, h: HeaderMap) -> Response {
    if !authed(&h) {
        return gw_error(401, "unauthorized");
    }
    gw.routes.fetch_add(1, Ordering::SeqCst);
    let ids = lock(&gw.offer).clone();
    axum::Json(json!({"server_ids": ids, "route_token": gw.token()})).into_response()
}

async fn gw_attest(State(gw): State<Arc<Gw>>, h: HeaderMap, body: Bytes) -> Response {
    if !authed(&h) {
        return gw_error(401, "unauthorized");
    }
    gw.attests.fetch_add(1, Ordering::SeqCst);
    let delay = *lock(&gw.attest_delay);
    tokio::time::sleep(delay).await;
    let asked: Value = serde_json::from_slice(&body).unwrap();
    let id = asked["server_id"].as_str().unwrap().to_owned();
    lock(&gw.attested).push(id.clone());
    let nonce = asked["nonce"].as_str().unwrap();
    let not_after = trishool_proxy_core::usage::now_ms() / 1000 + 3600;
    let card = json!({"e2e_key": gw.test_box(&id).e2e_key(), "not_after": not_after, "subject": {"model_release_id": "rel-1"}}).to_string();
    if gw.rebuild_after_proof_once.swap(false, Ordering::SeqCst) {
        gw.rebuild(&id);
    }
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(card.as_bytes())));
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
    if gw.refuse_token_once.swap(false, Ordering::SeqCst)
        || !token.as_ref().is_some_and(|t| lock(&gw.issued).contains(t))
    {
        return gw_error(403, "route_token_refused");
    }
    if lock(&gw.full).contains(&id) {
        let others: Vec<String> = lock(&gw.offer)
            .iter()
            .filter(|b| !lock(&gw.full).contains(*b))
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
    lock(&gw.opened).push(opened);
    let usage = json!({"prompt_tokens": 9, "completion_tokens": 5, "total_tokens": 14});
    let events = if stream {
        let mut events =
            TestBox::seal_stream(&plaintext, &["Hello from ", "the sealed box"]).unwrap();
        let done = events.pop().unwrap();
        events.push(json!({"usage": usage}));
        events.push(done);
        events
    } else {
        let answer = json!({"id": "x", "object": "chat.completion", "choices": [{"index": 0,
            "message": {"role": "assistant", "content": ANSWER}, "finish_reason": "stop"}], "usage": usage});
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
            let served = if gw.receipt_says_operator.load(Ordering::SeqCst) {
                json!({"zdr": true, "tee": "none", "trust": "operator_attested", "sealed": true})
            } else {
                json!({"zdr": true, "tee": "tdx+h100-cc", "trust": "hardware", "sealed": true})
            };
            signed_receipt(&id, &plaintext, &blob, text, served)
        } else {
            Value::Null
        };
        out.push_str(&json!({"type": "done", "receipt": receipt}).to_string());
        out.push('\n');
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
    card.insert("not_after_ms".into(), json!(now + 3_600_000));
    let signer = match *lock(&gw.card_seed) {
        Some(seed) => SigningKey::from_bytes(&seed),
        None => vector_seed("operator_private_seed_hex"),
    };
    let sig = signer.sign(&trishool_attest::canonical(&Value::Object(card.clone())).unwrap());
    card.insert("sig".into(), json!(URL_SAFE_NO_PAD.encode(sig.to_bytes())));
    axum::Json(Value::Object(card)).into_response()
}

async fn gateway() -> (Arc<Gw>, String) {
    let gw = Arc::new(Gw::default());
    *lock(&gw.offer) = vec!["box-a1".into(), "box-b2".into()];
    let app = Router::new()
        .route("/v1/models", get(gw_models))
        .route("/v1/e2e/route", post(gw_route))
        .route("/v1/e2e/attest", post(gw_attest))
        .route("/v1/e2e/chat/completions", post(gw_chat))
        .route("/v1/public/operator-cards/{id}", get(gw_operator_card))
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
fn fake_attestation(nonce: &str, keyset_digest: &str, bad: bool, phala_cpu: bool) -> String {
    use rmpv::Value as M;
    let mut quote = vec![0u8; 632];
    quote[0..2].copy_from_slice(&4u16.to_le_bytes());
    quote[4..8].copy_from_slice(&0x81u32.to_le_bytes());
    quote[568..600].copy_from_slice(&binding(&statement(keyset_digest, nonce)));
    let variant = if phala_cpu {
        "dstack-tdx"
    } else {
        "dstack-gcp-tdx"
    };
    let fake =
        json!({"nonce": nonce, "kd": keyset_digest, "bad": bad, "variant": variant}).to_string();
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
        let report = binding(&statement(
            quote["kd"].as_str().unwrap(),
            quote["nonce"].as_str().unwrap(),
        ));
        let compose = if quote["bad"] == json!(true) {
            "dd".repeat(32)
        } else {
            "c0".repeat(32)
        };
        let answer = json!({"is_valid": true, "details": {
            "quote_verified": true, "event_log_verified": true, "os_image_hash_verified": true,
            "tee_variant": quote["variant"],
            "report_data": format!("{}{}", hex::encode(report), "00".repeat(32)),
            "tcb_status": "UpToDate",
            "key_provider": {"name": "kms", "id": release().key_provider_id},
            "app_info": {"app_id": release().app_id, "compose_hash": compose, "os_image_hash": OS_IMAGE},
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
    let svc = Service::open(paths).unwrap();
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

fn lenient(s: &mut Settings) {
    s.strict_receipts = false;
}

// ---------------------------------------------------------------- the sealed path

// VarKrishin's next Phala CPU run (12 Dec 2026): a dstack-tdx box with no GPU is proven, the
// request is sealed to its key, and the answer opens here. The gateway carries sealed bytes only.
#[tokio::test]
async fn a_phala_cpu_box_is_proven_sealed_to_and_its_answer_opens_here() {
    let (gw, url) = gateway().await;
    lock(&gw.phala_cpu_boxes).extend(["box-a1".to_owned(), "box-b2".to_owned()]);
    let p = protected(&url, lenient).await;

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
    let p = protected(&url, lenient).await;

    let r = p.chat(false).await;

    assert_eq!(r.status(), 502);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn a_request_is_sealed_to_the_proven_box_and_the_answer_opens_here() {
    let (gw, url) = gateway().await;
    let p = protected(&url, lenient).await;

    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    let v = p.svc.verification().unwrap();
    assert!(v.ok);
    assert!(v.checks.iter().all(|c| c.ok == Some(true)));
    // The window never names boxes.
    assert!(!serde_json::to_string(&v).unwrap().contains("box-a1"));
    assert_eq!(r.headers()["x-trishool-receipt-verified"], "false");
    let answer: Value = r.json().await.unwrap();
    assert_eq!(answer["choices"][0]["message"]["content"], ANSWER);

    // The box read the prompt; the gateway only ever carried sealed bytes.
    assert_eq!(lock(&gw.opened)[0]["messages"][0]["content"], PROMPT);
    assert_eq!(lock(&gw.opened)[0]["max_tokens"], 4096);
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

    let p = protected(&url, lenient).await;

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
    let (_gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
    let r = p.chat(true).await;
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains("\"content\":\"Hello from \""), "{text}");
    assert!(text.contains("\"content\":\"the sealed box\""));
    assert!(text.contains("\"total_tokens\":14"));
    // The data events end with [DONE]; only the receipt-check comment follows it.
    let (data, _) = split_check(&text);
    assert!(data.ends_with("data: [DONE]\n\n"), "{text}");
}

// ---------------------------------------------------------------- stream receipts

const CHECK_PREFIX: &str = ": trishool-receipt-check ";

/// The stream split at its one receipt-check comment: (bytes before it, the check JSON).
fn split_check(body: &str) -> (&str, Value) {
    let at = body.find(CHECK_PREFIX).expect("a receipt-check comment");
    let (before, line) = body.split_at(at);
    assert!(line.ends_with("\n\n"), "{line:?}");
    assert_eq!(line.matches(CHECK_PREFIX).count(), 1);
    let json = line[CHECK_PREFIX.len()..].trim_end_matches('\n');
    (before, serde_json::from_str(json).unwrap())
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[tokio::test]
async fn a_stream_ends_with_the_receipt_check_after_done_and_hashes_what_was_sent() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;
    let r = p.chat(true).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    let body = r.text().await.unwrap();
    let (before, check) = split_check(&body);
    // The data events are untouched and end with [DONE]; the comment is the only thing after it.
    assert!(before.ends_with("data: [DONE]\n\n"), "{before}");
    assert!(before.contains("\"content\":\"Hello from \""));
    assert!(!before.contains(CHECK_PREFIX));
    assert_eq!(check["receipt_id"], RECEIPT_ID);
    assert_eq!(check["verified"], true, "{check}");
    assert_eq!(check["status"], "verified");
    assert_eq!(check["failed_step"], Value::Null);
    assert!(check["steps"].as_array().is_some_and(|s| !s.is_empty()));
    // stream_sha256 = SHA-256 of every byte before the comment; one changed byte changes it.
    assert_eq!(check["stream_sha256"], sha_hex(before.as_bytes()));
    let mut changed = before.as_bytes().to_vec();
    changed[10] ^= 1;
    assert_ne!(check["stream_sha256"], sha_hex(&changed));
}

// VarKrishin, 12 Dec 2026: the proxy stays a proxy. Its one trust check is that the key it seals
// to belongs to a proven box; the proxy adds no served-label step of its own. (The shared receipt
// checker, crates/receipts N36, still reads served.trust in its quote step.)
#[tokio::test]
async fn the_proxy_adds_no_served_label_check_of_its_own() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    gw.receipt_says_operator.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;

    let body = p.chat(true).await.text().await.unwrap();
    let (_, check) = split_check(&body);

    let steps = check["steps"].as_array().expect("steps");
    assert!(
        steps.iter().all(|s| s["step"] != "receipt_trust_mismatch"),
        "{check}"
    );
    assert_ne!(check["failed_step"], "receipt_trust_mismatch", "{check}");
}

#[tokio::test]
async fn a_stream_whose_receipt_fails_says_which_step_failed() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    gw.receipt_for_other_answer.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;
    let body = p.chat(true).await.text().await.unwrap();
    let (before, check) = split_check(&body);
    assert!(before.ends_with("data: [DONE]\n\n"));
    assert_eq!(check["verified"], false);
    assert_eq!(check["status"], "failed");
    assert_eq!(check["failed_step"], "hashes", "{check}");
    assert_eq!(check["stream_sha256"], sha_hex(before.as_bytes()));
}

#[tokio::test]
async fn a_stream_without_a_receipt_says_none() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
    let body = p.chat(true).await.text().await.unwrap();
    let (_, check) = split_check(&body);
    assert_eq!(check["verified"], false);
    assert_eq!(check["status"], "none");
    assert_eq!(check["failed_step"], "receipt_missing");
}

#[tokio::test]
async fn a_failed_stream_sends_its_error_event_then_a_none_check() {
    let (gw, url) = gateway().await;
    *lock(&gw.stream_fails_with) = Some("box_crashed".into());
    let p = protected(&url, lenient).await;
    let r = p.chat(true).await;
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    let body = r.text().await.unwrap();
    let (before, check) = split_check(&body);
    assert!(
        before.ends_with(
            "data: {\"error\":{\"code\":\"box_crashed\",\"message\":\"The request failed.\"}}\n\n"
        ),
        "{before}"
    );
    assert_eq!(check["receipt_id"], RECEIPT_ID);
    assert_eq!(check["verified"], false);
    assert_eq!(check["status"], "none");
    assert_eq!(check["failed_step"], "box_crashed");
    assert_eq!(check["steps"], json!([]));
    assert_eq!(check["stream_sha256"], sha_hex(before.as_bytes()));
}

#[tokio::test]
async fn a_whole_answer_passes_the_receipt_id_through() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    assert_eq!(r.headers()["x-trishool-receipt-verified"], "true");
    let body = r.text().await.unwrap();
    assert!(!body.contains(CHECK_PREFIX));
}

#[tokio::test]
async fn anthropic_messages_pass_the_receipt_id_through_and_add_no_comment() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;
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
        assert!(!body.contains(CHECK_PREFIX), "{body}");
        // The usage row keeps the receipt id, so it can be checked on the website.
        let row = p.svc.usage(1, None).remove(0);
        assert_eq!(
            row.receipt_id.as_deref(),
            Some(RECEIPT_ID),
            "stream={stream}"
        );
    }
}

#[tokio::test]
async fn strict_receipts_hold_back_an_answer_without_a_good_receipt() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 502);
    let body = r.text().await.unwrap();
    assert!(body.contains("receipt_failed"));
    assert!(!body.contains(ANSWER));
}

#[tokio::test]
async fn a_full_box_moves_to_the_gateways_next_choice_with_its_new_token() {
    let (gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
    assert_eq!(p.chat(false).await.status(), 200);
    let attests = gw.attests.load(Ordering::SeqCst);
    let sends = lock(&gw.sends).len();
    gw.rebuild_after_proof_once.store(true, Ordering::SeqCst);

    let r = p.chat(false).await;

    assert_eq!(r.status(), 200);
    assert_eq!(
        gw.attests.load(Ordering::SeqCst),
        attests + 2,
        "the stale proof, then one new one"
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
    // Answers carry receipts, so the proxy keeps each proof (as with the real gateway).
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
    assert_eq!(p.chat(false).await.status(), 200);
    let attests = gw.attests.load(Ordering::SeqCst);
    let sends = lock(&gw.sends).len();
    gw.moved_once.store(true, Ordering::SeqCst);

    let r = p.chat(false).await;

    assert_eq!(r.status(), 200);
    assert_eq!(
        gw.attests.load(Ordering::SeqCst),
        attests + 2,
        "its moved proof dropped, proven again"
    );
    assert_eq!(lock(&gw.sends).len() - sends, 2);
}

#[tokio::test]
async fn a_box_still_refusing_after_its_new_proof_is_returned_as_is_without_a_loop() {
    let (gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
    let p = proxy(&dead, lenient).await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Offline);
    assert_eq!(p.chat(false).await.status(), 503);
}

#[tokio::test]
async fn without_an_approved_release_protection_does_not_start() {
    let (gw, url) = gateway().await;
    let p = proxy(&url, |s| s.release.os_image_hash.clear()).await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Failed);
    assert_eq!(snap.problem.unwrap().code, "release_not_configured");
    assert_eq!(gw.routes.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------- the Local API's guards

#[tokio::test]
async fn the_local_api_needs_a_local_token() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
        s.strict_receipts = false;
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

#[tokio::test]
async fn before_protection_every_inference_is_refused() {
    let (gw, url) = gateway().await;
    let p = proxy(&url, lenient).await;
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
    let p = proxy(&url, lenient).await;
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
    s.strict_receipts = false;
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
    // The hardware and firmware checks are not applicable, never passed.
    assert_eq!(v.checks[0].ok, None);
    assert!(v.checks[0].detail.starts_with("Not applicable"));
    assert_eq!(v.checks[3].ok, None);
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
    assert_eq!(view.checks[0].title, "Signed by the proven box");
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
    let p = protected(&url, lenient).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:operator_key_unset",
    )
    .await;
    let v = p.svc.verification().unwrap();
    assert!(
        v.checks[0].detail.contains("no valid operator key"),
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
async fn a_client_that_hangs_up_at_done_still_gets_its_receipt_checked_and_recorded() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, lenient).await;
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

    // The check outlives the response: the request is recorded with its verdict.
    let mut recent = p.svc.snapshot().recent;
    for _ in 0..100 {
        if !recent.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        recent = p.svc.snapshot().recent;
    }
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].receipt, "verified");
}

// ---------------------------------------------------------------- what the privacy panel shows

#[tokio::test]
async fn the_panel_shows_each_requests_own_proof_not_a_passed_over_boxs_refusal() {
    // Review of #12: no operator key pinned, route [operator box, TEE box]. Every request passes
    // over the operator box and is served by the TEE box; the panel must say Verified each time.
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("opr-c3".into());
    *lock(&gw.offer) = vec!["opr-c3".into(), "box-a1".into()];
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
    refused_with(p.chat(false).await, 503, "no_sealed_box").await;
    assert!(
        p.svc.verification().is_none(),
        "no box was offered, so no proof was refused"
    );
}

#[tokio::test]
async fn verify_again_proves_one_box_and_sends_nothing() {
    let (gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
    p.svc.verify_again().await;
    assert!(!p.svc.verification().unwrap().ok);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn probe_passes_only_when_a_box_is_proven() {
    // It proves the first box this proxy may use that passes (both offered boxes bad = a fail).
    let (gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
    assert!(p.svc.probe().await.is_ok());

    let (gw2, url2) = gateway().await;
    lock(&gw2.offer).clear();
    let empty = protected(&url2, lenient).await;
    assert!(
        empty.svc.probe().await.is_err(),
        "no box offered is not a pass"
    );

    let (gw3, url3) = gateway().await;
    lock(&gw3.bad).extend(["box-a1".into(), "box-b2".into()]);
    let bad = protected(&url3, lenient).await;
    assert!(
        bad.svc.probe().await.is_err(),
        "wrong software is not a pass"
    );
    assert!(lock(&gw3.sends).is_empty());

    let off = proxy(&url, lenient).await;
    assert_eq!(off.svc.probe().await.unwrap_err().code, "not_protected");
    assert!(lock(&gw.sends).is_empty());
}

// Encrypted or refuse (VarKrishin, 12 Dec 2026): once protection is turned off, a request is
// refused and nothing reaches the gateway, sealed or plain.
#[tokio::test]
async fn after_stop_a_request_is_refused_and_nothing_is_sent() {
    let (gw, url) = gateway().await;
    let p = protected(&url, lenient).await;
    p.svc.stop();
    let sent_before = lock(&gw.sends).len();

    let r = p.chat(false).await;

    assert_eq!(r.status(), 503);
    assert!(r.text().await.unwrap().contains("not_protected"));
    assert_eq!(lock(&gw.sends).len(), sent_before);
}

// A restart that fails leaves the last proven engine in memory: the state alone must stop it
// being used. Failed (no approved release) and Offline (gateway unreachable) both refuse, and the
// gateway the old engine knows sees nothing more.
#[tokio::test]
async fn a_failed_or_offline_restart_never_uses_the_last_proven_box() {
    let dead = format!("http://127.0.0.1:{}", free_port());
    type Change = Box<dyn Fn(&mut Settings)>;
    let changes: [(&str, Change); 2] = [
        ("failed", Box::new(|s| s.release.os_image_hash.clear())),
        ("offline", Box::new(move |s| s.gateway_url = dead.clone())),
    ];
    for (name, change) in changes {
        let (gw, url) = gateway().await;
        let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
    let p = protected(&url, lenient).await;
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
