# What the proxy does, and does not do

The Trishool proxy runs on the customer's computer. It is small on purpose: it does the few
things a customer must do themselves to keep a prompt private, and nothing else.

## It does

- **Forward OpenAI and Anthropic calls.** Your tools talk to it on loopback as if it were the
  API; it passes the call on to the Trishool gateway.
- **Seal each request to the box the gateway picked.** It encrypts the body to that box's
  sealing key, so the gateway carries it but can't read it.
- **Check that box's proof, once.** Before sealing to a box for the first time, it checks the
  box's hardware proof:
  - the dstack verifier passes the quote, event log and OS image measurement;
  - the box is TDX;
  - the proof binds the sealing key it encrypts to;
  - the box's keys come from Trishool's KMS, or from any other key provider (Phala today, others later) with
    Trishool's signed box card naming exactly what the box proved.

  The dstack verifier runs on this machine, or on another machine over https pinned to its
  certificate's key (`TRISHOOL_E2E_VERIFIER_PIN`); anything else stops start-up.

  An operator-attested box (no TEE) is checked by Trishool's signed operator card instead, and
  only where box trust allows it.
- **Reuse that proof.** It keeps the proof per box until near its end:
  - requests to a proven box never wait on a proof;
  - the proof is refreshed in the background in its last 5 minutes;
  - parallel first requests to a new box share one proof;
  - returning to an earlier box needs no new proof.
- **Re-prove once on a new key.** If a box comes back with a new sealing key under the same id
  (it restarted), the proxy proves it again once and resends the request once.
- **Skip refused boxes for a while.** A box ruled out by its kind is skipped for 10 minutes,
  then tried again.
- **Decrypt the answer** and check its receipt.

## It does not

- **Route or pick boxes.** The gateway owns routing, route tickets, model choices, and
  busy / no-model errors. The proxy uses the box it is given.
- **Hold release, compose or OS image lists.** Trishool's KMS gives keys only to the releases
  Trishool allows. For a box on another KMS, the platform's signed card carries the decision.
  An optional advanced pin exists, off by default.
- **Have a retry policy of its own.** Beyond the one re-prove and resend above, it does only
  what the gateway's answer asks: one fresh route when the gateway answers busy or unavailable
  (409/502/503/504), and the next box on the gateway's own list (at most 3). A box that
  answered 409 is never sent the same request again: when the fresh route offers no other box,
  the 409 is the answer.
- **Rate-limit.** The gateway does that.
- **Judge or state hardware or firmware.** It shows no hardware or firmware line and never
  refuses a box for its firmware (TCB) status; the platform's verify page states those. The
  proxy only proxies (VarKrishin, 12 and 13 Dec 2026).
- **Do TLS.** It listens on loopback, plain HTTP. It embeds no certificates and makes no
  self-signed ones. The connection to the gateway uses the gateway's normal HTTPS; a verifier on another
  machine is reached over HTTPS pinned to its key.

## Decided: the fallback

> If the proof check ever becomes a hassle, fall back to trusting the API, as Chutes does.
> Decided by VarKrishin, 13 Dec 2026.

This is settled. Don't reopen it. If keeping the proof check costs more than it gives, the
proxy stops checking proofs and trusts the Trishool API.
