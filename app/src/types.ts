// Mirrors crates/core/src/types.rs and service.rs (serde JSON). Keep them in step.
// Snapshot.boxes exists for the CLI's diagnostics; the window never shows it.

export type Protection = "off" | "starting" | "protected" | "failed" | "offline";

export interface Problem {
  code: string;
  plain: string;
  action: string;
}

export interface LocalApi {
  url: string;
  port: number;
  listening: boolean;
  network_access: boolean;
}

export interface SessionTotals {
  requests: number;
  prompt_tokens: number;
  completion_tokens: number;
  receipts_verified: number;
  receipts_failed: number;
  errors: number;
  since_ms: number;
}

export type ReceiptVerdict = "verified" | "failed" | "pending" | "none";

export interface UsageRecord {
  id: string;
  at_ms: number;
  agent: string;
  model: string;
  box_id: string;
  stream: boolean;
  prompt_tokens: number;
  completion_tokens: number;
  latency_ms: number;
  status: "ok" | "error" | string;
  error_code: string | null;
  receipt: ReceiptVerdict | string;
  receipt_failed_step: string | null;
  /** "tee" | "operator_attested" | null (no box reached) */
  trust?: string | null;
  /** The gateway's receipt id: checkable on the Trishool website. */
  receipt_id?: string | null;
}

export interface BoxProof {
  server_id: string;
  short: string;
  model: string;
  gpu_count: number;
  tcb_status: string | null;
  os_image_hash: string | null;
  compose_hash: string | null;
  app_id: string | null;
  release_id: string | null;
  weights_hash: string | null;
  card_expires_ms: number;
  proven_at_ms: number;
  /** false for an operator-attested box (no TEE). */
  tee: boolean;
  /** "tee" | "operator_attested" */
  trust: string;
  /** e.g. "operator-attested (proved by operator)" */
  trust_label: string;
  /** The CPU TEE dstack-verifier named, e.g. "dstack-tdx"; null for a non-TEE box. */
  cpu_tee: string | null;
  /** "CPU TEE: dstack-tdx · GPUs: none · TEE · trust: tee" */
  hardware: string;
}

export interface AgentInfo {
  id: string;
  name: string;
  protocol: string;
  installed: boolean;
  connected: boolean;
  model: string | null;
  config_path: string;
  after_connect: string;
}

export interface ModelInfo {
  id: string;
  sealed: boolean;
}

export interface AgentPlan {
  agent: string;
  config_path: string;
  changes: string[];
  revision: string;
}

export interface ApprovedRelease {
  os_image_hash: string;
  compose_hashes: string[];
  app_id: string;
  key_provider_id: string;
  tee_variants: string[];
  tcb_statuses: string[];
}

/** "all" (default) | "tee_only" | "non_tee_only"; any other string is unknown and fails closed. */
export type BoxTrust = "all" | "tee_only" | "non_tee_only" | (string & {});

export interface Settings {
  gateway_url: string;
  port: number;
  listen_address: string;
  allow_network_access: boolean;
  client_hosts: string[];
  prefix_hint: boolean;
  connect_on_launch: boolean;
  open_at_login: boolean;
  strict_receipts: boolean;
  verifier_url: string;
  nras_url: string;
  nras_keys_url: string;
  release: ApprovedRelease;
  /** The platform's operator key, pinned (Ed25519, base64url). Empty: operator-attested boxes are refused. */
  operator_key: string;
  /** Where operator cards are served; empty = the gateway URL. */
  platform_url: string;
  /**
   * Which kinds of box this proxy seals to. Hidden: not shown in the app UI; set with
   * TRISHOOL_BOX_TRUST (or the older TRISHOOL_TEE_ONLY). Anything other than the three names
   * (the backend writes "box_trust_unknown") refuses every box; never read it as "all".
   */
  box_trust: BoxTrust;
  appearance: "system" | "light" | "dark" | string;
  notifications: boolean;
}

export interface Snapshot {
  version: string;
  protection: Protection;
  protected_since_ms: number | null;
  problem: Problem | null;
  signed_in: boolean;
  key_hint: string | null;
  gateway_url: string;
  local_api: LocalApi;
  token_hint: string;
  session: SessionTotals;
  recent: UsageRecord[];
  agents: AgentInfo[];
  boxes: BoxProof[];
  release_configured: boolean;
}

/** One plain check in the verification or receipt panel. ok: true passed, false failed, null not run. */
export interface CheckView {
  title: string;
  detail: string;
  ok: boolean | null;
}

/** The last hardware proof, in plain words (service.rs Verification). */
export interface Verification {
  ok: boolean;
  checked_at_ms: number;
  valid_until_ms: number | null;
  checks: CheckView[];
  /** [label, value] pairs, e.g. ["Hardware", "Intel TDX confidential VM (dstack-tdx) · GPUs: none"]. */
  details: [string, string][];
  summary: string;
  /** false when the proven box is operator-attested (no TEE). */
  tee: boolean;
  /** "secure hardware (TEE)" | "operator-attested (proved by operator)"; "" before a proof. */
  trust: string;
}

/** One request's receipt panel (service.rs ReceiptView). */
export interface ReceiptView {
  record: UsageRecord;
  /** false for an operator-attested box; null when no box was reached. */
  tee: boolean | null;
  trust: string | null;
  checks: CheckView[];
  receipt: unknown | null;
}
