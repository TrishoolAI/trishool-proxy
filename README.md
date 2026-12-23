# Trishool Proxy

Seal your AI requests so only verified secure hardware can read them.

Your tools (Claude Code, Codex, OpenCode, anything that speaks the OpenAI or Anthropic API)
talk to a **Local API** on your computer. For every request the proxy:

```text
 your tool ──► Local API (local token) ──► ask the Trishool gateway for a route
                                       ──► prove that hardware is genuine and runs the approved release
                                       ──► seal the request so only that hardware can open it
                                       ──► send; open the sealed answer here; pass its signed receipt on
```

Trishool's gateway carries the sealed bytes but can't read them. If anything can't be proven,
nothing is sent: there is no fallback to plain requests. The proxy doesn't check receipts: each
answer carries its signed receipt and `x-receipt-id`, checked on the Trishool website or by you.

Three ways to run it, one core:

| | For | Secrets |
|---|---|---|
| Desktop app (`app/`) | Mac, Windows, Linux | OS keychain |
| `trishool-proxy` command | servers, scripts | OS keychain, or an owner-only file |
| Docker image | containers | owner-only file in `/data` |

What the proxy does and does not do (and the decided fallback): [docs/PROXY-SCOPE.md](docs/PROXY-SCOPE.md).

## Command line

```bash
cargo install --path crates/cli          # or: cargo build --release -p trishool-proxy-cli
trishool-proxy login                     # hidden prompt; or: echo "$KEY" | trishool-proxy login --stdin
trishool-proxy serve                     # Local API at http://127.0.0.1:8787/v1, protection on
trishool-proxy token show --reveal       # the local token your tools use
```

| Command | Does |
|---|---|
| `serve` (`start`) | Runs the Local API and protection until stopped; retries every 30 s while failed or offline |
| `status` | Protected or not, endpoint, masked token. Exit 0 protected, 2 not. Protected = key, gateway and approved release check out and box trust is a known value (an unknown or conflicting `TRISHOOL_BOX_TRUST` / `TRISHOOL_TEE_ONLY` stops protection); boxes are proven per request |
| `login` / `logout` | Save or forget the API key (never an argument, never printed) |
| `token show [--reveal] [--agent ID]`, `token rotate` | The local token; rotating updates connected agents |
| `models` | Models your key can use; only sealed ones work |
| `usage`, `usage export [PATH] --format csv\|json`, `usage clear --yes` | History: counts only, never content |
| `receipt ID` | One request's signed receipt, as the box signed it; ID is the request id (`req-…`) or the receipt id (`rcpt-…`). Not kept in reseller mode |
| `agents list`, `agents connect ID [--model M] [--dry-run] [--revision R]`, `agents disconnect ID` | Point coding agents at the proxy, each with its own token |
| `doctor [--model M]` | Every step, and proves one box for a sealed model, or for `M` (sends nothing): fails if none can be proven |
| `settings show`, `settings set KEY VALUE`, `settings reset` | Settings (`--json` everywhere) |

`--home DIR` (or `TRISHOOL_PROXY_HOME`) keeps everything in one folder.

## Docker

```bash
docker build --platform linux/amd64 -t trishool-proxy .
docker run -d --name trishool-proxy \
  -p 127.0.0.1:8787:8787 -v trishool-proxy:/data \
  -e TRISHOOL_API_KEY="$KEY" \
  -e TRISHOOL_CLIENT_HOSTS=trishool-proxy \
  trishool-proxy
docker exec trishool-proxy trishool-proxy token show --reveal
```

- Publish the port on `127.0.0.1` and use the **same port** inside and out: the proxy checks the
  `Host` header against its own port.
- Other containers reach it by name: list that name in `TRISHOOL_CLIENT_HOSTS`.
- The container is healthy only while protected (key, gateway and approved release check out, and
  box trust is a known value: an unknown or conflicting `TRISHOOL_BOX_TRUST` / `TRISHOOL_TEE_ONLY` stops protection). A box
  is proven for each request before anything is sent; run `doctor` to prove one now. It runs as a
  non-root user.
- The image carries dstack-verifier 0.6.6 (pinned by digest) and runs it on the container's own
  loopback for `serve`; it is never published. Set `TRISHOOL_E2E_VERIFIER` to use your own. The
  image is `linux/amd64` (the verifier is an x86-64 binary).

## Run it as a reseller

For resellers (SayGM, OpenRouter, ...) who serve their own end users with one Trishool key. Run
the proxy next to your servers. Your end users' requests are readable on your servers only; from
the proxy to the box nobody can read them, Trishool's gateway included. The proxy only proxies:
Trishool's gateway picks the box, the proxy proves that box and refuses if the proof fails.

```bash
docker build --platform linux/amd64 -t trishool-proxy .     # until a published image exists
docker run -d --name trishool-proxy --restart unless-stopped \
  -p 10.0.0.5:8787:8787 \
  -e TRISHOOL_RESELLER=1 \
  -e TRISHOOL_API_KEY="$TRISHOOL_API_KEY" \
  -e TRISHOOL_LOCAL_TOKEN="$(openssl rand -hex 32)" \
  -e TRISHOOL_CLIENT_HOSTS=10.0.0.5,trishool-proxy \
  trishool-proxy                                   # once published: ghcr.io/…/trishool-proxy@sha256:<digest>
```

- **Pin the image by digest** (`image@sha256:…`), never a moving tag: the digest is the exact
  proxy and verifier you reviewed.
- `-p`: publish on a private interface, and use the **same port** inside and out (the `Host`
  check includes the port). `TRISHOOL_CLIENT_HOSTS` lists the names or IPs your servers call it
  by; anything else is refused (421).
- The API key can come from a file instead: `-e TRISHOOL_API_KEY_FILE=/run/secrets/trishool-key`
  with the file mounted read-only, owned by uid 10001 and `chmod 600` (start-up stops otherwise).
  No keychain is used.
- Your servers call `http://10.0.0.5:8787/v1/chat/completions` (or `/v1/messages`) with
  `Authorization: Bearer $TRISHOOL_LOCAL_TOKEN`, exactly as they would call OpenAI.
- Without Docker: `trishool-proxy serve --reseller` with the same variables (and a dstack-verifier
  on this machine at `http://localhost:8080`, or `TRISHOOL_E2E_VERIFIER` https + pin).

**Headers**

| Header | Meaning |
|---|---|
| `X-Trishool-Cache-Salt: <id>` | One opaque id per end user: 1–128 characters of `A-Z a-z 0-9 . _ : @ + / = -`, sent once. Keeps prefix caching apart between your end users. Anything else is refused with 400 `invalid_cache_salt`, before anything is sent |
| `X-Trishool-Conversation-Id` | Optional, as anywhere: keeps a conversation on one box |

The proxy turns the id into that end user's `cache_salt` =
`hex(HMAC-SHA256(key = this install's salt or the API key, "trishool-end-user-cache-salt-v1" 0x00 id))`
and seals it inside the request body; the prefix hint is derived from it. The header and the id
never leave the proxy, and the box never sees your raw id. Two end users get different cache keys;
one end user's repeats share one. Another reseller's end user with the same id never shares yours.
No header: the install's own salt, as before. The header wins over a `cache_salt` in the body.

**What is checked, per request.** The gateway offers a box; before anything is sealed the proxy
proves it with its own fresh nonce: the TDX quote and event log through dstack-verifier, the
sealing key bound into the proof, and the box's keys coming from Trishool's KMS (which releases
keys only to the releases Trishool approves) or, for a box on another KMS (Phala), Trishool's
signed box card naming exactly what the box proved. Operator-attested boxes need Trishool's signed
operator card. Then the request is sealed (ML-KEM-768) to that box, the sealed answer is opened
here, and the box's signed receipt is passed back unchanged (`x-receipt-id` header on every answer,
`trishool_receipt` in a whole answer). Check it on the Trishool website, or with
`GET /v1/receipts/{id}` on the gateway. The proxy does not judge receipts itself.
The proxy adds fields before sealing (its one-time response key, `max_tokens` if missing, the
cache salt, the hint key), so your own request body never hashes to the receipt's `req_sha256`.
Every answer carries `x-trishool-request-sha256` (and a whole answer `trishool_request_sha256`):
the SHA-256 of exactly what was sealed, to compare with the receipt's `req_sha256`. The sealed bytes
themselves are never kept or shown (they hold the hint key).
The API's rate-limit headers (`x-ratelimit-*`, and `Retry-After` on a 429) are passed through on
the OpenAI and Anthropic routes, whole or streamed, answered or refused; no other gateway header is.
When the API refuses a request with a 4xx in its own error shape (for example `402
insufficient_credits` or `credit_limit_reached`), its `code`, `message`, `type` and `param` reach
you as is (on the Anthropic route: its `code` and `message`). Other fields, 5xx bodies and the
proxy's own refusals (`key_refused`, `box_proof_refused:*`, ...) keep the proxy's code and plain words.

**Admission.** Default: follow Trishool's approved releases through the KMS check above (nothing
to set), and Trishool's published list (`GET /v1/public/attestations`, read at most once a minute):
a TEE box's compose hash must be listed and not retired, and the OS measurements in its verified
quote (MRTD, RTMR0-2) must equal a current entry's — the same rule as `trishool-verify`
(`box_proof_refused:release_not_published` / `release_retired` / `release_os_not_published` /
`release_os_mismatch`).
A box whose release is retired after it was proven stops being used at its next request. If the
list can't be read, new boxes get `503 release_list_unavailable`; boxes already proven keep
serving. Optional pinning on top: `TRISHOOL_ADMISSION_COMPOSE_HASHES` (and `_OS_IMAGE_HASH`,
`_APP_ID`), comma-separated; a box outside the pin is refused.

**On failure.** Nothing is ever sent unsealed. A box that fails its proof gets nothing and the
next box the gateway offers is tried; only if every offered box fails does the request answer 502
`box_proof_refused:<reason>`. dstack-verifier or NRAS unreachable: 503
`dstack_verifier_unavailable` / `nras_unavailable` (boxes already proven keep serving).
API key refused by the gateway (at start or later): 503 `key_refused`. Other not-protected
states (gateway down at start, release not configured): 503 `not_protected`. `/v1/messages`
errors use Anthropic's shape with the same `code` inside `error`. Errors are JSON
`{"error": {"code", "message"}}`; a broken stream ends with an `error` event.

**Health and logs.** `GET /health` (no token): `protected`, and in reseller mode the counts since
start (`requests`, `errors`, `prompt_tokens`, `completion_tokens`, `boxes_proven`). In reseller
mode it answers **503 until protected** (point your load balancer's readiness check at it), and
protection waits for the dstack-verifier to answer (`dstack_verifier_unavailable` until then;
retried every 5 s). The container is healthy only while protected. Logs are JSON lines on stderr with ids, codes and counts only:
`box proven` (box id, trust, compose hash, OS image hash, release, card expiry), `box not proven`
(box id, code), and one `request` line per request (request id, model, box id, stream, whether an
end-user salt was sent, token counts, receipt id, status, error code, ms). Never a prompt, an
answer, a salt, a key or a token. Nothing per request is written to disk in reseller mode.

## Settings from the environment

| Variable | Meaning |
|---|---|
| `TRISHOOL_API_KEY` | API key; wins over the saved one and is never written |
| `TRISHOOL_API_KEY_FILE` | File holding the API key (used when `TRISHOOL_API_KEY` is unset). Must be owner-only (`chmod 600`), else start-up stops |
| `TRISHOOL_LOCAL_TOKEN` | Use this local token (24+ characters) instead of a random one, on every start |
| `TRISHOOL_RESELLER=1` | Reseller mode, as `serve --reseller` (see "Run it as a reseller") |
| `TRISHOOL_PROXY_HOME` | One folder for config and data |
| `TRISHOOL_SECRETS=file` | Owner-only file instead of the keychain |
| `TRISHOOL_GATEWAY` | Gateway URL (default production, `https://api.trishool.ai`; dev is `https://api-dev.trishool.ai`) |
| `TRISHOOL_PORT`, `TRISHOOL_LISTEN` | Local API port and bind address |
| `TRISHOOL_ALLOW_NETWORK_ACCESS=1` | Allow a non-loopback bind |
| `TRISHOOL_CLIENT_HOSTS` | Extra `Host` values, comma-separated |
| `TRISHOOL_E2E_HINT=0` | Don't send the keyed prefix hint |
| `TRISHOOL_E2E_VERIFIER` | dstack-verifier URL. On this machine (`http://localhost…`, `127.0.0.1`, `[::1]`), or another machine over `https://` with `TRISHOOL_E2E_VERIFIER_PIN`. Anything else stops start-up |
| `TRISHOOL_E2E_VERIFIER_PIN` | SHA-256 (hex) of the remote verifier certificate's public key (SPKI); the connection must present that key. Required for a verifier on another machine. Get it with `openssl s_client -connect HOST:443 </dev/null \| openssl x509 -pubkey -noout \| openssl pkey -pubin -outform der \| sha256sum` |
| `TRISHOOL_ADMISSION_KEY_PROVIDER_ID` | Trishool's KMS id; built in, set only to override. Our KMS gives keys only to the releases Trishool allows. A box on any other KMS (e.g. Phala's) is used only with Trishool's signed box card (`GET /v1/public/box-cards/{id}`) naming exactly the compose, OS image, KMS and sealing key the box proved |
| `TRISHOOL_ADMISSION_TEE_VARIANTS` | Optional, comma-separated: TDX hosts accepted. Unset = any |
| `TRISHOOL_ADMISSION_OS_IMAGE_HASH`, `_COMPOSE_HASHES`, `_APP_ID` | Advanced, off by default: pin exact releases yourself (each comma-separated). Unset = not checked |
| `TRISHOOL_OPERATOR_KEY` | Trishool's operator key (from `GET /v1/public/operator-key`). Built in for production and dev: it follows the gateway, so set it only to override. Checks operator cards and box cards; empty on a gateway that isn't ours = both are refused |
| `TRISHOOL_PLATFORM_URL` | Where operator cards are served (default: the gateway URL) |
| `TRISHOOL_BOX_TRUST` | Which kinds of box to seal to: `all` (default), `tee_only` or `non_tee_only`. Anything else refuses every box (`box_trust_unknown`). Not shown in the app; Trishool staff set box trust per account or key so the gateway doesn't offer the other kind |
| `TRISHOOL_PROOF_ENFORCE` | `on` (default) or `off`: testing only, see [Testing mode](#testing-mode). Anything but the exact word `off` is on |
| `TRISHOOL_TEE_ONLY=1` | Older alias for `TRISHOOL_BOX_TRUST=tee_only` (off only for a clear no: `0`, `false`, `no`, `off`). If both are set and disagree, every box is refused |
| `TRISHOOL_LOG` | Log filter, e.g. `info` |

## Operator-attested boxes (no TEE)

Some boxes run without secure hardware. They prove themselves with their own box key, which signs
this app's random challenge, and Trishool's operator vouches for them with a signed operator card
(`GET /v1/public/operator-cards/{server_id}`). The proxy accepts one only if the card verifies with
the operator key **pinned in settings** (`operator_key`, never learned online), is unexpired, names
this box and its box key, and the box's signature covers this app's nonce and the sealing-key
card. Such boxes are shown as `tee: false`, "operator-attested (proved by operator)"; the hardware and
firmware checks read "not applicable", never passed. The box's operator could read prompts sent to
it; Trishool's gateway still can't.

## Box trust

| `TRISHOOL_BOX_TRUST` | Seals to | Refused before sealing (`box_proof_refused:…`) |
|---|---|---|
| `all` (default) | TEE and operator-attested boxes | — |
| `tee_only` | TEE boxes only | operator-attested boxes (`tee_only`) |
| `non_tee_only` | operator-attested boxes only | TEE boxes (`non_tee_only`) |
| anything else, or disagreeing with `TRISHOOL_TEE_ONLY` | nothing | every box (`box_trust_unknown`), before it is even asked for a proof; the app says so |

A refused box is passed over for the next one the gateway offers; nothing is ever sealed to it.
`TRISHOOL_TEE_ONLY=1` still works as `tee_only`; set alone to a clear no it turns `tee_only` off.
A settings file from before box trust with `tee_only = true` reads as `tee_only`.

## Which box, and when a box fails its proof

The client names only a model. The proxy asks the gateway which boxes serve it (best first),
fetches the first box's proof, checks it here, and seals the request to that box's key. If the
box fails its proof (for example a canary on a release that isn't published yet), nothing is
sealed to it and the next box on the gateway's list is tried (up to 3). Only when every offered
box fails does the client see `502 box_proof_refused:<code>`. A box that failed its proof is
skipped for 30 s, then proved again, so a refused canary costs one proof, not one per request
(outages are never remembered; testing mode remembers nothing). A checker outage
(`dstack_verifier_unavailable`, `nras_unavailable`) is a `503`, retried once; boxes already
proven keep serving.

## Testing mode

`TRISHOOL_PROOF_ENFORCE=off` (or `serve --proof-enforce off`) is for testing only. Default is on;
anything but the exact word `off` (`OFF`, `0`, `false`, a typo) keeps it on. It is never saved.

| | Enforcement on (default) | Enforcement off (testing) |
|---|---|---|
| Every proof check | runs | runs (never skipped, never kept on failure: checked again on each request) |
| Box fails its proof | not sent; next box, else `502 box_proof_refused:<code>` | WARN log with the exact code; **sent anyway** |
| Answer header `x-trishool-proof` | `ok` | `ok`, or `not-enforced:<code>` |
| `/health` | `"enforce": true` | `"enforce": false`, `"not_enforced_sends": <n>` |
| No sealing key in the box's card | refused | refused (nothing can be sealed) |
| Box trust, checker outages, local token, Host, browser Origin, cache-salt check, sealing | enforced | enforced |

At start-up it logs `PROOF ENFORCEMENT OFF: TESTING ONLY` (and `serve` prints a banner). Never
run it this way with real data.

## What is never kept, logged or shown

Prompts, answers, sealed plaintext, one-time keys, the API key (only its last 4 characters are
shown), local tokens (masked unless revealed), the hint key, and the gateway's route tokens.

The Local API refuses: a missing or wrong local token (401), any browser `Origin` (403), a `Host`
that isn't this machine or an allowed client host (421), and every request while not protected
(503). It listens on `127.0.0.1` unless network access is allowed.

## Develop

```bash
cargo test --workspace                  # core, attestation, receipts, end-to-end
cd app && npm install && npm run tauri dev
cd app && npm run mockup                # the design mockup, one HTML file
```

The end-to-end tests (`crates/core/tests/e2e.rs`) run the whole sealed path against a fake
gateway and fake sealed boxes, with no network.
