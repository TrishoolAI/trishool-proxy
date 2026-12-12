# Real attestation fixtures

`gcp-tdx-h100-6dec.*`: one passed dev recheck of 6 Dec 2026 (box on Google TDX with an H100 in
CC mode), from the public `GET /v1/attestations/{id}/evidence` record on api-dev (the platform
keeps the same record in `tests/fixtures/adversarial/h100-recheck-6dec.json`). Public by design;
no secrets.

- `.attestation.hex`: dstack's VersionedAttestation (MessagePack, hex), as dstack-verifier saw it.
  Its TDX quote is version 4, debug off.
- `.report_data.hex`: the 32-byte binding its quote's report_data starts with (then 32 zeros).

`phala-tdx-cpu-12dec.*`: VarKrishin's Phala CPU box 01a26a6d, 12 Dec 2026 (dstack-0.6.6, Phala
bare-metal TDX, no GPU), from the public `GET /v1/attestations/d6a5667b…/evidence` record on
api-dev. Public by design; no secrets.

- `.attestation.hex`: dstack's VersionedAttestation (MessagePack, hex). Its TDX quote is version 4,
  debug off; its runtime events have `gpu-policy-hash` and no `gpu-attestation`.
- `.report_data.hex`: the 32-byte binding its quote's report_data starts with.
- `.verifier.json`: dstack-verifier's answer for it, as the platform kept it.
