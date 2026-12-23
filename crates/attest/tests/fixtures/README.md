# Real attestation fixtures

`tdx-gpu-6dec.*`: one passed recheck of 6 Dec 2026 (a TDX box with a GPU in CC mode), from its
public `GET /v1/attestations/{id}/evidence` record. Public by design; no secrets.

- `.attestation.hex`: dstack's VersionedAttestation (MessagePack, hex), as dstack-verifier saw it.
  Its TDX quote is version 4, debug off.
- `.report_data.hex`: the 32-byte binding its quote's report_data starts with (then 32 zeros).

`tdx-cpu-12dec.*`: a CPU-only TDX box, 12 Dec 2026 (dstack-0.6.6, bare-metal TDX, no GPU), from
its public `GET /v1/attestations/{id}/evidence` record. Public by design; no secrets.

- `.attestation.hex`: dstack's VersionedAttestation (MessagePack, hex). Its TDX quote is version 4,
  debug off; its runtime events have `gpu-policy-hash` and no `gpu-attestation`.
- `.report_data.hex`: the 32-byte binding its quote's report_data starts with.
- `.verifier.json`: dstack-verifier's answer for it, as the platform kept it.
