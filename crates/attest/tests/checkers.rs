//! Port of the platform's `test_checkers.py`: dstack-verifier and NVIDIA NRAS, each faked at
//! the HTTP boundary. NRAS's answers are signed with keys made for these tests only.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use trishool_attest::{CpuVerifier, DstackVerifierHttp, GpuVerifier, NrasClient};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const NVIDIA_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCqaVoyZBE2o+t/xZoJ
zwydtsOpG6zpBh9IbKHNRx2QXyR1tGnjgiLjc/lgyBnVRmyhZANiAASLxTDuP7Oj
OYPezFzTKh/3au8OakTVT4EIiQyY4ThqPfS/w6iwetZUWcLDlSbiGNz5ZGrhJqqp
wMb4JPIxPRO1TtTKjM+qnkQCL0oejsPzYPgzVV2Dwp9FBrKbAiIhswQ=
-----END PRIVATE KEY-----\n";
const NVIDIA_X: &str = "i8Uw7j-zozmD3sxc0yof92rvDmpE1U-BCIkMmOE4aj30v8OosHrWVFnCw5Um4hjc";
const NVIDIA_Y: &str = "-WRq4SaqqcDG-CTyMT0TtU7UyozPqp5EAi9KHo7D82D4M1Vdg8KfRQaymwIiIbME";

const OTHER_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBJv61NND3Upyo4PIJG
+ERYa9D7B+l8dOLKU1SHAy6VALc4J//+WwV43PFs+BBPSM2hZANiAASvJi6xC0el
o1qsO8oNbFlBvs5SNWxw31xTjx4b4ZTs+DI/385ADr+fb7ldgIEtCA4SM2ANDBjs
EzFWa6c1BdG48bS4Mtzeop9CZrRKRLfS6pH1r1vs2Wsa/lyqDaP0DNY=
-----END PRIVATE KEY-----\n";
#[allow(dead_code)]
const OTHER_X: &str = "ryYusQtHpaNarDvKDWxZQb7OUjVscN9cU48eG-GU7PgyP9_OQA6_n2-5XYCBLQgO";
#[allow(dead_code)]
const OTHER_Y: &str = "EjNgDQwY7BMxVmunNQXRuPG0uDLc3qKfQma0SkS30uqR9a9b7NlrGv5cqg2j9AzW";

const NEW_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDC1fE4868tS0qldk9x8
jvVxNxiuLawB/7MKDux0s1ayo4id91QSNdlyK1b1hefAytqhZANiAARFkqfr8dDd
acIX12lAq906g97V5Dx3ZfJ3RH57OyoQYNg622kHbIrRZwEK7mSUHQJwET0mwl1z
NfkN9oCmr1cCAUHNj9b0zy/GzPFCa6u7wZpvFCdL/PIqhohRepzajTs=
-----END PRIVATE KEY-----\n";
const NEW_X: &str = "RZKn6_HQ3WnCF9dpQKvdOoPe1eQ8d2Xyd0R-ezsqEGDYOttpB2yK0WcBCu5klB0C";
const NEW_Y: &str = "cBE9JsJdczX5DfaApq9XAgFBzY_W9M8vxszxQmuru8GabxQnS_zyKoaIUXqc2o07";

const NOW: i64 = 1_800_000_000;
fn nonce() -> String {
    "ab".repeat(32)
}

fn evidences() -> Vec<Value> {
    vec![json!({"arch": "HOPPER", "certificate": "Y2VydA==", "evidence": "ZXZp", "nonce": nonce()})]
}

fn jwk(kid: &str, x: &str, y: &str) -> Value {
    json!({"kty": "EC", "crv": "P-384", "kid": kid, "x": x, "y": y, "alg": "ES384", "use": "sig"})
}

fn nvidia_jwk() -> Value {
    jwk("nv-1", NVIDIA_X, NVIDIA_Y)
}

fn new_jwk() -> Value {
    jwk("nv-2", NEW_X, NEW_Y)
}

fn sign(claims: Value, pem: &str, kid: &str) -> String {
    let mut base =
        json!({"iss": "https://nras.attestation.nvidia.com", "iat": NOW - 5, "exp": NOW + 600});
    for (key, value) in claims.as_object().expect("object") {
        base[key] = value.clone();
    }
    let mut header = Header::new(Algorithm::ES384);
    header.kid = Some(kid.into());
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).expect("pem");
    jsonwebtoken::encode(&header, &base, &key).expect("sign")
}

fn signed(claims: Value) -> String {
    sign(claims, NVIDIA_PEM, "nv-1")
}

fn overall_with(changes: Value) -> String {
    let mut claims = json!({"x-nvidia-overall-att-result": true, "eat_nonce": nonce()});
    for (key, value) in changes.as_object().expect("object") {
        claims[key] = value.clone();
    }
    signed(claims)
}

fn overall() -> String {
    overall_with(json!({}))
}

fn gpu_claims() -> Value {
    json!({
        "hwmodel": "GH100 A01 GSP BROM",
        "measres": "success",
        "x-nvidia-gpu-attestation-report-nonce-match": true,
    })
}

fn gpu_token() -> String {
    signed(gpu_claims())
}

fn good_answer() -> Value {
    json!([["JWT", overall()], {"GPU-0": gpu_token()}])
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}

fn fixed_clock() -> Arc<dyn Fn() -> f64 + Send + Sync> {
    Arc::new(|| NOW as f64)
}

async fn keys_at(server: &MockServer, keys: Vec<Value>) {
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": keys})))
        .mount(server)
        .await;
}

fn nras_for(server: &MockServer) -> NrasClient {
    NrasClient::new(
        &format!("{}/v3/attest/gpu", server.uri()),
        &format!("{}/jwks.json", server.uri()),
        http(),
    )
    .with_clock(fixed_clock())
}

/// An NRAS answering `answer` with `status`, and NVIDIA's keys being just nv-1.
async fn nras(answer: Value, status: u16) -> (MockServer, NrasClient) {
    let server = MockServer::start().await;
    keys_at(&server, vec![nvidia_jwk()]).await;
    Mock::given(method("POST"))
        .and(path("/v3/attest/gpu"))
        .respond_with(ResponseTemplate::new(status).set_body_json(answer))
        .mount(&server)
        .await;
    let client = nras_for(&server);
    (server, client)
}

/// Answers each try with the next status (the last one repeats).
struct Statuses {
    steps: Vec<u16>,
    tries: Arc<AtomicUsize>,
    body: Value,
}

impl Respond for Statuses {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        let tried = self.tries.fetch_add(1, Ordering::SeqCst);
        let status = self.steps[tried.min(self.steps.len() - 1)];
        ResponseTemplate::new(status).set_body_json(self.body.clone())
    }
}

async fn statuses_at(
    server: &MockServer,
    verb: &str,
    at: &str,
    steps: Vec<u16>,
    body: Value,
) -> Arc<AtomicUsize> {
    let tries = Arc::new(AtomicUsize::new(0));
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(Statuses {
            steps,
            tries: tries.clone(),
            body,
        })
        .mount(server)
        .await;
    tries
}

fn verifier(server: &MockServer) -> DstackVerifierHttp {
    DstackVerifierHttp::new(&server.uri(), http())
}

// ---- dstack-verifier ----

#[tokio::test]
async fn dstack_verifier_gets_the_attestation_and_its_answer_comes_back() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/verify"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"is_valid": true, "details": {}})),
        )
        .mount(&server)
        .await;

    let answer = verifier(&server).verify("beef").await.expect("answer");

    assert_eq!(answer, json!({"is_valid": true, "details": {}}));
    let seen = server.received_requests().await.expect("recorded");
    assert_eq!(seen.len(), 1);
    let body: Value = serde_json::from_slice(&seen[0].body).expect("json");
    assert_eq!(body, json!({"attestation": "beef"}));
}

#[tokio::test]
async fn a_failing_dstack_verifier_is_unavailable_not_a_pass() {
    for status in [500, 502, 503] {
        let server = MockServer::start().await;
        statuses_at(&server, "POST", "/verify", vec![status], json!({})).await;
        let refused = verifier(&server)
            .verify("beef")
            .await
            .expect_err("unavailable");
        assert_eq!(
            refused.code, "dstack_verifier_unavailable",
            "status {status}"
        );
    }
}

#[tokio::test]
async fn an_unreachable_dstack_verifier_is_unavailable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    let client = DstackVerifierHttp::new(&format!("http://127.0.0.1:{port}"), http());

    let refused = client.verify("beef").await.expect_err("unavailable");

    assert_eq!(refused.code, "dstack_verifier_unavailable");
}

#[tokio::test]
async fn a_proof_dstack_verifier_cannot_read_is_not_valid_and_not_tried_again() {
    let server = MockServer::start().await;
    let tries = statuses_at(
        &server,
        "POST",
        "/verify",
        vec![400, 200],
        json!({"is_valid": true, "details": {}}),
    )
    .await;

    let answer = verifier(&server).verify("beef").await.expect("answer");

    assert_eq!(answer, json!({"is_valid": false, "details": {}}));
    assert_eq!(tries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_dstack_verifier_answer_that_is_not_an_object_is_not_valid() {
    let server = MockServer::start().await;
    statuses_at(&server, "POST", "/verify", vec![200], json!([1, 2])).await;

    let answer = verifier(&server).verify("beef").await.expect("answer");

    assert_eq!(answer["is_valid"], json!(false));
}

#[tokio::test]
async fn a_passing_dstack_verifier_outage_is_tried_once_more() {
    let server = MockServer::start().await;
    let tries = statuses_at(
        &server,
        "POST",
        "/verify",
        vec![503, 200],
        json!({"is_valid": true, "details": {}}),
    )
    .await;

    let answer = verifier(&server).verify("beef").await.expect("answer");

    assert_eq!(answer["is_valid"], json!(true));
    assert_eq!(tries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn dstack_verifier_failing_twice_is_unavailable() {
    let server = MockServer::start().await;
    let tries = statuses_at(&server, "POST", "/verify", vec![503, 502, 200], json!({})).await;

    let refused = verifier(&server)
        .verify("beef")
        .await
        .expect_err("unavailable");

    assert_eq!(refused.code, "dstack_verifier_unavailable");
    assert_eq!(tries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_dstack_verifier_bug_is_unavailable_and_not_tried_again() {
    let server = MockServer::start().await;
    let tries = statuses_at(&server, "POST", "/verify", vec![500, 200], json!({})).await;

    let refused = verifier(&server)
        .verify("beef")
        .await
        .expect_err("unavailable");

    assert_eq!(refused.code, "dstack_verifier_unavailable");
    assert_eq!(tries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_hung_dstack_verifier_is_unavailable_within_its_deadline() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .mount(&server)
        .await;
    let client = verifier(&server).with_deadline(Duration::from_millis(300));
    let started = Instant::now();

    let refused = client.verify("beef").await.expect_err("unavailable");

    assert_eq!(refused.code, "dstack_verifier_unavailable");
    assert!(started.elapsed() < Duration::from_millis(600));
}

// ---- NRAS ----

#[tokio::test]
async fn nras_gets_the_evidence_list_and_the_gpu_nonce() {
    let (server, client) = nras(good_answer(), 200).await;

    client.verify(&evidences(), &nonce()).await.expect("claims");

    let seen = server.received_requests().await.expect("recorded");
    let posts: Vec<_> = seen
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .collect();
    assert_eq!(posts.len(), 1);
    // Compact JSON, keys in the order NRAS documents them.
    let body = String::from_utf8(posts[0].body.clone()).expect("utf8");
    let expected = json!({
        "nonce": nonce(),
        "arch": "HOPPER",
        "evidence_list": [{"certificate": "Y2VydA==", "evidence": "ZXZp"}],
        "claims_version": "3.0",
    });
    assert_eq!(body, expected.to_string());
}

#[tokio::test]
async fn nras_claims_come_back_one_per_gpu_when_signed_by_nvidia() {
    let (_server, client) = nras(good_answer(), 200).await;

    let claims = client.verify(&evidences(), &nonce()).await.expect("claims");

    let models: Vec<_> = claims.iter().map(|c| c["hwmodel"].clone()).collect();
    assert_eq!(models, vec![json!("GH100 A01 GSP BROM")]);
}

#[tokio::test]
async fn nras_answers_we_cannot_trust_give_no_claims() {
    let other_gpu = sign(gpu_claims(), OTHER_PEM, "nv-1");
    let other_overall = sign(
        json!({"x-nvidia-overall-att-result": true, "eat_nonce": nonce()}),
        OTHER_PEM,
        "nv-1",
    );
    let mut no_exp = json!({"x-nvidia-overall-att-result": true, "eat_nonce": nonce()});
    no_exp["exp"] = Value::Null;
    let hs256 = jsonwebtoken::encode(
        &Header {
            kid: Some("nv-1".into()),
            ..Header::new(Algorithm::HS256)
        },
        &json!({"x-nvidia-overall-att-result": true, "eat_nonce": nonce(), "exp": NOW + 600}),
        &EncodingKey::from_secret(b"secret"),
    )
    .expect("hs256");
    let cases = vec![
        (
            "gpu_token_signed_by_another_key",
            json!([["JWT", overall()], {"GPU-0": other_gpu}]),
        ),
        (
            "overall_token_signed_by_another_key",
            json!([["JWT", other_overall], {}]),
        ),
        (
            "overall_result_false",
            json!([["JWT", overall_with(json!({"x-nvidia-overall-att-result": false}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "overall_result_truthy_not_true",
            json!([["JWT", overall_with(json!({"x-nvidia-overall-att-result": 1}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "another_nonce",
            json!([["JWT", overall_with(json!({"eat_nonce": "cd".repeat(32)}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "expired",
            json!([["JWT", overall_with(json!({"exp": NOW - 120}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "expired_at_the_leeway_edge",
            json!([["JWT", overall_with(json!({"exp": NOW - 60}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "no_exp",
            json!([["JWT", overall_with(no_exp)], {"GPU-0": gpu_token()}]),
        ),
        (
            "issued_in_the_future",
            json!([["JWT", overall_with(json!({"iat": NOW + 120}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "not_yet_valid",
            json!([["JWT", overall_with(json!({"nbf": NOW + 120}))], {"GPU-0": gpu_token()}]),
        ),
        (
            "exp_not_a_number",
            json!([["JWT", overall_with(json!({"exp": "later"}))], {"GPU-0": gpu_token()}]),
        ),
        ("not_es384", json!([["JWT", hs256], {"GPU-0": gpu_token()}])),
        ("no_gpu_tokens", json!([["JWT", overall()]])),
        ("empty_gpu_tokens", json!([["JWT", overall()], {}])),
        (
            "gpu_token_not_text",
            json!([["JWT", overall()], {"GPU-0": 5}]),
        ),
        ("not_a_list", json!({"not": "a list"})),
    ];
    for (name, answer) in cases {
        let (_server, client) = nras(answer, 200).await;
        let claims = client
            .verify(&evidences(), &nonce())
            .await
            .expect("no outage");
        assert!(claims.is_empty(), "{name}");
    }
}

#[tokio::test]
async fn a_token_within_the_leeway_still_passes() {
    let answer = json!([["JWT", overall_with(json!({"exp": NOW - 59, "iat": NOW + 60}))], {"GPU-0": gpu_token()}]);
    let (_server, client) = nras(answer, 200).await;

    assert_eq!(
        client
            .verify(&evidences(), &nonce())
            .await
            .expect("claims")
            .len(),
        1
    );
}

#[tokio::test]
async fn nras_refusing_the_evidence_gives_no_claims_and_is_not_tried_again() {
    let server = MockServer::start().await;
    keys_at(&server, vec![nvidia_jwk()]).await;
    let tries = statuses_at(
        &server,
        "POST",
        "/v3/attest/gpu",
        vec![400, 200],
        json!({"message": "INVALID_EVIDENCE"}),
    )
    .await;

    let claims = nras_for(&server)
        .verify(&evidences(), &nonce())
        .await
        .expect("no outage");

    assert!(claims.is_empty());
    assert_eq!(tries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_failing_nras_is_unavailable_not_a_pass() {
    let (_server, client) = nras(json!({}), 503).await;

    let refused = client
        .verify(&evidences(), &nonce())
        .await
        .expect_err("unavailable");

    assert_eq!(refused.code, "nras_unavailable");
}

#[tokio::test]
async fn evidence_nras_cannot_take_gives_no_claims() {
    let cases = vec![
        vec![],
        vec![json!({"arch": "HOPPER"})],
        vec![json!({"arch": "AMPERE", "certificate": "c", "evidence": "e"})],
        vec![json!("not an object")],
        vec![
            json!({"arch": "HOPPER", "certificate": "c", "evidence": "e"}),
            json!({"arch": "BLACKWELL", "certificate": "c", "evidence": "e"}),
        ],
        vec![json!({"arch": "HOPPER", "certificate": "", "evidence": "e"})],
    ];
    for (index, case) in cases.into_iter().enumerate() {
        let (server, client) = nras(good_answer(), 200).await;
        let claims = client.verify(&case, &nonce()).await.expect("no outage");
        assert!(claims.is_empty(), "case {index}");
        assert!(
            server
                .received_requests()
                .await
                .expect("recorded")
                .is_empty(),
            "case {index}"
        );
    }
}

#[tokio::test]
async fn a_passing_nras_outage_is_tried_once_more() {
    let server = MockServer::start().await;
    keys_at(&server, vec![nvidia_jwk()]).await;
    let tries = statuses_at(
        &server,
        "POST",
        "/v3/attest/gpu",
        vec![503, 200],
        good_answer(),
    )
    .await;

    let claims = nras_for(&server)
        .verify(&evidences(), &nonce())
        .await
        .expect("claims");

    assert_eq!(claims.len(), 1);
    assert_eq!(tries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn nras_failing_twice_is_unavailable() {
    let server = MockServer::start().await;
    keys_at(&server, vec![nvidia_jwk()]).await;
    let tries = statuses_at(
        &server,
        "POST",
        "/v3/attest/gpu",
        vec![504, 503, 200],
        good_answer(),
    )
    .await;

    let refused = nras_for(&server)
        .verify(&evidences(), &nonce())
        .await
        .expect_err("unavailable");

    assert_eq!(refused.code, "nras_unavailable");
    assert_eq!(tries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_passing_outage_of_nvidias_keys_is_tried_once_more() {
    let server = MockServer::start().await;
    let tries = statuses_at(
        &server,
        "GET",
        "/jwks.json",
        vec![503, 200],
        json!({"keys": [nvidia_jwk()]}),
    )
    .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(good_answer()))
        .mount(&server)
        .await;

    let claims = nras_for(&server)
        .verify(&evidences(), &nonce())
        .await
        .expect("claims");

    assert_eq!(claims.len(), 1);
    assert_eq!(tries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn nvidias_keys_failing_is_unavailable() {
    let server = MockServer::start().await;
    statuses_at(&server, "GET", "/jwks.json", vec![404], json!({})).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(good_answer()))
        .mount(&server)
        .await;

    let refused = nras_for(&server)
        .verify(&evidences(), &nonce())
        .await
        .expect_err("unavailable");

    assert_eq!(refused.code, "nras_unavailable");
}

#[tokio::test]
async fn a_hung_nras_is_unavailable_within_its_deadline() {
    let server = MockServer::start().await;
    keys_at(&server, vec![nvidia_jwk()]).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
        .mount(&server)
        .await;
    let client =
        nras_for(&server).with_deadlines(Duration::from_millis(300), Duration::from_secs(5));
    let started = Instant::now();

    let refused = client
        .verify(&evidences(), &nonce())
        .await
        .expect_err("unavailable");

    assert_eq!(refused.code, "nras_unavailable");
    assert!(started.elapsed() < Duration::from_millis(600));
}

#[test]
fn the_join_checks_worst_case_fits_inside_the_hubs_wait() {
    // The hub waits 45 s for a whole join; each check stops at its own deadline, retries included.
    let worst = trishool_attest::DSTACK_VERIFIER_DEADLINE
        + trishool_attest::NRAS_ATTEST_DEADLINE
        + trishool_attest::NRAS_KEYS_DEADLINE;
    assert!(worst <= Duration::from_secs(45 - 3));
}

// ---- NVIDIA adding signing keys ----

fn signed_by_new(claims: Value) -> String {
    sign(claims, NEW_PEM, "nv-2")
}

/// NVIDIA's key list is published[0] until the first fetch, then each next entry.
struct Rotating {
    published: Vec<Vec<Value>>,
    fetches: Arc<AtomicUsize>,
}

impl Respond for Rotating {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        let fetched = self.fetches.fetch_add(1, Ordering::SeqCst);
        let keys = &self.published[fetched.min(self.published.len() - 1)];
        ResponseTemplate::new(200).set_body_json(json!({"keys": keys}))
    }
}

async fn rotating(
    published: Vec<Vec<Value>>,
    clock: Arc<Mutex<f64>>,
) -> (MockServer, NrasClient, Arc<AtomicUsize>) {
    let server = MockServer::start().await;
    let fetches = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(Rotating {
            published,
            fetches: fetches.clone(),
        })
        .mount(&server)
        .await;
    let answer = json!([
        ["JWT", signed_by_new(json!({"x-nvidia-overall-att-result": true, "eat_nonce": nonce()}))],
        {"GPU-0": signed_by_new(json!({"hwmodel": "GH100 A01 GSP BROM", "measres": "success"}))},
    ]);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer))
        .mount(&server)
        .await;
    let client = nras_for(&server).with_clock(Arc::new(move || *clock.lock().expect("clock")));
    (server, client, fetches)
}

#[tokio::test]
async fn a_key_nvidia_added_after_our_copy_is_fetched_and_the_box_passes() {
    // night7 (7 Dec 21:44): NVIDIA added a signing key at 21:31; our 1-hour copy didn't have it.
    let clock = Arc::new(Mutex::new(NOW as f64));
    let (_server, client, fetches) = rotating(
        vec![vec![nvidia_jwk()], vec![nvidia_jwk(), new_jwk()]],
        clock.clone(),
    )
    .await;
    client
        .refresh_keys()
        .await
        .expect("our copy, from before NVIDIA added nv-2");
    *clock.lock().expect("clock") += 600.0;

    let claims = client.verify(&evidences(), &nonce()).await.expect("claims");

    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0]["hwmodel"], json!("GH100 A01 GSP BROM"));
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_made_up_key_id_is_refused_and_fetches_nvidias_keys_at_most_once_per_gap() {
    let clock = Arc::new(Mutex::new(NOW as f64));
    let (_server, client, fetches) = rotating(vec![vec![nvidia_jwk()]], clock.clone()).await;
    client.refresh_keys().await.expect("keys");
    *clock.lock().expect("clock") += 600.0;

    assert!(
        client
            .verify(&evidences(), &nonce())
            .await
            .expect("no outage")
            .is_empty()
    );
    assert!(
        client
            .verify(&evidences(), &nonce())
            .await
            .expect("no outage")
            .is_empty()
    );
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        2,
        "the second check comes within the gap"
    );
    *clock.lock().expect("clock") += trishool_attest::NRAS_KEYS_REFETCH_GAP_SECONDS;
    assert!(
        client
            .verify(&evidences(), &nonce())
            .await
            .expect("no outage")
            .is_empty()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_fresh_copy_of_the_keys_is_never_fetched_twice_in_one_check() {
    let clock = Arc::new(Mutex::new(NOW as f64));
    let (_server, client, fetches) = rotating(vec![vec![nvidia_jwk()]], clock).await;

    assert!(
        client
            .verify(&evidences(), &nonce())
            .await
            .expect("no outage")
            .is_empty()
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn our_copy_of_the_keys_lasts_an_hour() {
    let clock = Arc::new(Mutex::new(NOW as f64));
    let (_server, client, fetches) = rotating(vec![vec![new_jwk()]], clock.clone()).await;

    // (The tokens expire after 600 s; only the fetches count here.)
    assert_eq!(
        client
            .verify(&evidences(), &nonce())
            .await
            .expect("claims")
            .len(),
        1
    );
    *clock.lock().expect("clock") += 3599.0;
    client
        .verify(&evidences(), &nonce())
        .await
        .expect("no outage");
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    *clock.lock().expect("clock") += 1.0;
    client
        .verify(&evidences(), &nonce())
        .await
        .expect("no outage");
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
}
