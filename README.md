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
| `receipt ID` | One request's signed receipt, as the box signed it |
| `agents list`, `agents connect ID [--model M] [--dry-run] [--revision R]`, `agents disconnect ID` | Point coding agents at the proxy, each with its own token |
| `doctor` | Every step, and proves one box for a sealed model (sends nothing): fails if none can be proven |
| `settings show`, `settings set KEY VALUE`, `settings reset` | Settings (`--json` everywhere) |

`--home DIR` (or `TRISHOOL_PROXY_HOME`) keeps everything in one folder.

## Docker

```bash
docker build -t trishool-proxy .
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

## Settings from the environment

| Variable | Meaning |
|---|---|
| `TRISHOOL_API_KEY` | API key; wins over the saved one and is never written |
| `TRISHOOL_LOCAL_TOKEN` | Use this local token instead of a random one |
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
