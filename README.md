# Trishool Proxy

**Seal your AI requests so only a proven secure box can read them.**

Run the proxy next to your servers (or on your laptop). Your code talks to it exactly like the
OpenAI or Anthropic API. For every request the proxy:

```text
 your code ──► proxy (local token)
                 ├─ asks the Trishool API which box serves the model
                 ├─ proves that box itself: genuine Intel TDX hardware, a published release
                 ├─ seals the request so only that box can open it
                 └─ opens the sealed answer here and hands back the box's signed receipt
```

Trishool's API carries the sealed bytes but cannot read them. If a box cannot be proven,
nothing is sent: there is no fallback to plain requests.

**Who it is for:** integrators and resellers who call Trishool from their own servers, and
developers who want sealed requests from their own tools.

Full guide: https://trishool.ai/docs/providers/send-requests

In this README: [Quick start](#quick-start-docker), [Call it](#call-it), [Settings](#settings),
[Reseller mode](#reseller-mode), [What it checks](#what-it-checks), [Errors](#errors).

## Quick start (Docker)

You need Docker and a Trishool API key ([get one](https://trishool.ai/docs/providers/get-access)). Three steps: put the
key in a file, run the proxy, check it is protected.

```bash
install -m 600 /dev/null trishool-key && printf '%s' "$YOUR_KEY" > trishool-key
sudo chown 10001 trishool-key                     # the container runs as uid 10001

docker run -d --name trishool-proxy --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -v "$PWD/trishool-key:/run/secrets/trishool-key:ro" \
  -e TRISHOOL_API_KEY_FILE=/run/secrets/trishool-key \
  -e TRISHOOL_LOCAL_TOKEN="$(openssl rand -hex 32)" \
  ghcr.io/trishoolai/trishool-proxy@sha256:5f8ea1aeb28c4d75e7f268a8fc664f3fc5af91bda9f6cfe233df246a5cf1f0b1

docker exec trishool-proxy trishool-proxy status   # exit 0 = protected
```

- **Pin the image by digest**, never a moving tag: the digest is the exact proxy you reviewed. The digest above is linux/amd64, built from commit 830dfec.
- Publish the port with the **same number inside and out**: the proxy checks the `Host` header,
  port included.
- The key file must be owned by uid 10001 and `chmod 600`, or the proxy stops at start-up. On
  Docker Desktop for Mac the owner does not carry into the container: put the key in a named
  Docker volume owned by 10001 and mount that at `/run/secrets` instead.
- `TRISHOOL_LOCAL_TOKEN` is a secret you choose. Your servers send it as
  `Authorization: Bearer <token>` (or `x-api-key`). Your servers never hold your Trishool key:
  it stays inside the proxy.

## Call it

OpenAI SDK (Python):

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="<TRISHOOL_LOCAL_TOKEN>")
answer = client.chat.completions.create(
    model="<model>", messages=[{"role": "user", "content": "Hello"}]
)
```

Anthropic SDK (Python):

```python
from anthropic import Anthropic

client = Anthropic(base_url="http://127.0.0.1:8787", api_key="<TRISHOOL_LOCAL_TOKEN>")
answer = client.messages.create(
    model="<model>", max_tokens=512, messages=[{"role": "user", "content": "Hello"}]
)
```

Routes: `/v1/chat/completions`, `/v1/messages`, `/v1/messages/count_tokens`, `/v1/models`, and
`/health` (no token).

- **Stream long answers.** Streaming works on both APIs (`stream=True`). An answer that is not
  streamed arrives only when it is finished, so a long one can hit a timeout on the way.
- **Keep the receipt id.** Every answer carries `x-receipt-id`. Store it with the request in your
  logs, and you can check that answer at any time ([Receipts](https://trishool.ai/docs/providers/receipts)).

## Settings

| Variable | Meaning |
|---|---|
| `TRISHOOL_API_KEY_FILE` | File holding your API key. Must be owner-only (`chmod 600`) or start-up stops |
| `TRISHOOL_API_KEY` | The key itself, instead of a file. Never written to disk |
| `TRISHOOL_LOCAL_TOKEN` | The token your servers send (24 characters or more). Unset: a random one, shown by `trishool-proxy token show --reveal` |
| `TRISHOOL_CLIENT_HOSTS` | Extra names or IPs your servers use to reach the proxy, comma-separated (for example a container name or a private IP). Anything else is refused |
| `TRISHOOL_PORT` | Port to listen on (image default `8787`) |
| `TRISHOOL_RESELLER=1` | Reseller mode, below |
| `TRISHOOL_BOX_TRUST` | `all` (default), `tee_only` or `non_tee_only`: which kinds of box to seal to, below |
| `TRISHOOL_GATEWAY` | API base URL. Default `https://api.trishool.ai`. For any other gateway also set `TRISHOOL_OPERATOR_KEY` |
| `TRISHOOL_OPERATOR_KEY` | Trishool's operator key for that gateway (from its `GET /v1/public/operator-key`). Built in for the default gateway |
| `TRISHOOL_LOG` | Log level, for example `info` |

Advanced, off by default: `TRISHOOL_ADMISSION_COMPOSE_HASHES`, `TRISHOOL_ADMISSION_OS_IMAGE_HASH`
and `TRISHOOL_ADMISSION_APP_ID` pin exact releases yourself (comma-separated);
`TRISHOOL_E2E_VERIFIER` (with `TRISHOOL_E2E_VERIFIER_PIN` for another machine) uses your own
quote verifier instead of the one in the image. `TRISHOOL_PROOF_ENFORCE=off` is for testing
only: boxes that fail their proof are still sent requests. Never use it with real data.

## Reseller mode

For resellers who serve their own end users with one Trishool key. Set `TRISHOOL_RESELLER=1`
and publish the port on a private interface:

```bash
docker run -d --name trishool-proxy --restart unless-stopped \
  -p 10.0.0.5:8787:8787 \
  -v "$PWD/trishool-key:/run/secrets/trishool-key:ro" \
  -e TRISHOOL_API_KEY_FILE=/run/secrets/trishool-key \
  -e TRISHOOL_LOCAL_TOKEN="$(openssl rand -hex 32)" \
  -e TRISHOOL_CLIENT_HOSTS=10.0.0.5 \
  -e TRISHOOL_RESELLER=1 \
  ghcr.io/trishoolai/trishool-proxy@sha256:5f8ea1aeb28c4d75e7f268a8fc664f3fc5af91bda9f6cfe233df246a5cf1f0b1
```

- Nothing per request is written to disk. Logs are JSON lines with ids, codes and counts, never
  a prompt, answer, key or token.
- `GET /health` answers 503 until the proxy is protected: point your load balancer's readiness
  check at it.
- Send `X-Trishool-Cache-Salt: <end user id>` (1 to 128 characters of `A-Z a-z 0-9 . _ : @ + / = -`)
  to keep prompt caching apart between your end users. The id never leaves the proxy.
- Send `Idempotency-Key: <your id>` (1 to 255 printable ASCII characters) to make a retry safe:
  the API refuses a second request with the same key while the first is still running
  (`503 idempotency_in_progress`, `Retry-After: 2`).

## What it checks

Before anything is sealed, the proxy proves the box with its own fresh nonce:

- an Intel TDX quote that verifies, with the sealing key bound into it;
- a release on Trishool's published list, not retired, with matching OS measurements (the same
  rule as [trishool-verify](https://github.com/TrishoolAI/trishool-verify));
- the box's keys come from a key service the proxy trusts, or a box card Trishool signed naming
  exactly what the box proved.

A box that fails is skipped and the next one offered is tried (up to 3). Every answer carries
the box's signed receipt (`x-receipt-id`) and `x-trishool-request-sha256`, the hash of exactly
what was sealed, so you can check the receipt yourself with
[trishool-verify](https://github.com/TrishoolAI/trishool-verify) or on the Trishool website.

**Box trust.** Besides TEE boxes, the network may offer operator-attested boxes (no secure
hardware): Trishool signs a card for each one, and the proxy checks it. Their operator could
read prompts sent to them; Trishool's API still cannot. Set `TRISHOOL_BOX_TRUST=tee_only` to
seal to TEE boxes only.

## Errors

Errors are JSON `{"error": {"code", "message", "type", "param"}}`, OpenAI's shape (Anthropic's
shape on `/v1/messages`).

| Status | Code | Meaning |
|---|---|---|
| 401 | `unauthorized` | missing or wrong local token |
| 403 | `forbidden_origin` | a browser `Origin` header: browsers are refused |
| 421 | `forbidden_host` | `Host` is not this machine or a `TRISHOOL_CLIENT_HOSTS` entry |
| 400 | `invalid_cache_salt` | bad `X-Trishool-Cache-Salt` |
| 400 | `invalid_idempotency_key` | bad `Idempotency-Key` |
| 502 | `box_proof_refused:<reason>` | every box offered failed its proof; nothing was sent |
| 503 | `not_protected`, `key_refused` | not protected yet, or the API refused your key |
| 503 | `dstack_verifier_unavailable`, `nras_unavailable`, `release_list_unavailable` | a checker is unreachable; boxes already proven keep serving |

The API's own 4xx errors (for example `402 insufficient_credits`) and rate-limit headers pass
through unchanged. Every code, what it means and whether to retry: [Error codes](https://trishool.ai/docs/providers/error-codes).

## Other ways to run it

- **Command line:** `cargo install --path crates/cli`, then `trishool-proxy login` and
  `trishool-proxy serve` (Local API at `http://127.0.0.1:8787/v1`). `trishool-proxy doctor`
  proves one box now without sending anything.
- **Desktop app** (Mac, Windows, Linux) in `app/`.

What the proxy does and does not do: [docs/PROXY-SCOPE.md](docs/PROXY-SCOPE.md).

## Develop

```bash
cargo test --workspace
docker build --platform linux/amd64 -t trishool-proxy .
```

## Security

Found a security problem? Please do not open a public issue. Report it privately through
GitHub: see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
