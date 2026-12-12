// What the window shows, and nothing more. Boxes, proofs, tickets, route caches and hashes stay in the
// background service's state; the end user sees whether they are protected, their Local API, their
// agents and their usage. `fromLive` maps the core's Snapshot (+ Verification, usage) onto this; the
// sample functions below draw the same screens for the mockup and the plain-browser preview.

import type { CheckView, ReceiptView, Settings, Snapshot, UsageRecord, Verification } from "./types";

export type Phase = "off" | "verifying" | "protected" | "failed" | "offline";

export type Account = { name: string; key_last4: string };

export type Recent = {
  id: string;
  at_ms: number;
  agent: string;
  model: string;
  tokens: number;
  /** Prompt (in) and completion (out) tokens. */
  in: number;
  out: number;
  /** "protected": receipt verified. "checking": receipt still being checked. "failed": receipt did not verify. "error": request failed. */
  result: "protected" | "checking" | "failed" | "error";
  /** The gateway's receipt id, when one came: checkable on the Trishool website. */
  receipt_id?: string | null;
};

export type AgentView = {
  id: string;
  name: string;
  installed: boolean;
  connected: boolean;
  /** Plain one-liner after connecting, e.g. "Restart claude". */
  after: string;
  /** The settings file the app writes when connecting. */
  config_path: string;
};

export type View = {
  phase: Phase;
  since_ms: number | null;
  /** "Now" for the elapsed timer and relative times. Ticks once a second in the app. */
  now_ms: number;
  /** Verifying: what it is doing now. Failed/offline/off: the reason in plain words. */
  note: string | null;
  /** What the user can do about `note` (shown when the app isn't retrying on its own). */
  note_action: string | null;
  /** When the app next retries a failed proof on its own. */
  retry_at_ms: number | null;
  /** The last passed proof, for the "Verified 14:31 · TEE · Intel TDX (dstack-gcp-tdx) · GPUs: 8" line. */
  verified: { at_ms: number; summary: string } | null;
  account: Account | null;
  endpoint: string;
  /** The Local API is listening on that endpoint. */
  listening: boolean;
  network_access: boolean;
  token_masked: string;
  session: { requests: number; tokens: number; protected_pct: number | null };
  recent: Recent[];
  /** Every request kept on this computer (newest first), for the Usage page. */
  history: Recent[];
  agents: AgentView[];
  version: string;
};

/** The settings the Settings page and Local API dialog show. */
export type SettingsView = Pick<Settings, "open_at_login" | "connect_on_launch" | "notifications" | "appearance" | "port" | "allow_network_access" | "client_hosts">;

export type Check = CheckView;

/** The Privacy verification panel. */
export type VerificationView = Verification;

/** One request's receipt panel. */
export type ReceiptModel = {
  id: string;
  /** "verified" | "failed" | "pending" | "none" */
  receipt: string;
  ok: boolean;
  at_ms: number;
  agent: string;
  model: string;
  in: number;
  out: number;
  error_code: string | null;
  checks: Check[];
  signed: unknown | null;
  receipt_id?: string | null;
};

// ---- mapping the live service onto the view ----

const PHASES: Record<Snapshot["protection"], Phase> = { off: "off", starting: "verifying", protected: "protected", failed: "failed", offline: "offline" };

export function toRecent(r: UsageRecord): Recent {
  const result: Recent["result"] =
    r.status !== "ok" ? "error" : r.receipt === "verified" ? "protected" : r.receipt === "pending" ? "checking" : "failed";
  return { id: r.id, at_ms: r.at_ms, agent: r.agent, model: r.model, in: r.prompt_tokens, out: r.completion_tokens, tokens: r.prompt_tokens + r.completion_tokens, result, receipt_id: r.receipt_id ?? null };
}

export function fromLive(snap: Snapshot, verification: Verification | null, usage: UsageRecord[], retry_at_ms: number | null, now_ms: number): View {
  const phase = PHASES[snap.protection];
  const s = snap.session;
  const checked = s.receipts_verified + s.receipts_failed;
  return {
    phase,
    since_ms: snap.protected_since_ms,
    now_ms,
    note: snap.problem?.plain ?? (phase === "verifying" ? "Checking the gateway's hardware proof" : null),
    note_action: snap.problem?.action ?? null,
    retry_at_ms: phase === "failed" || phase === "offline" ? retry_at_ms : null,
    verified: verification?.ok ? { at_ms: verification.checked_at_ms, summary: verification.summary } : null,
    account: snap.signed_in ? { name: "Trishool", key_last4: (snap.key_hint ?? "").replace(/^…/, "") } : null,
    endpoint: snap.local_api.url,
    listening: snap.local_api.listening,
    network_access: snap.local_api.network_access,
    token_masked: snap.token_hint || "—",
    session: { requests: s.requests, tokens: s.prompt_tokens + s.completion_tokens, protected_pct: checked ? Math.round((s.receipts_verified / checked) * 100) : null },
    recent: snap.recent.map(toRecent),
    history: usage.map(toRecent),
    agents: snap.agents.map((a) => ({ id: a.id, name: a.name, installed: a.installed, connected: a.connected, after: a.after_connect, config_path: a.config_path })),
    version: snap.version,
  };
}

export function toReceipt(v: ReceiptView): ReceiptModel {
  const r = v.record;
  return {
    id: r.id,
    receipt: r.receipt,
    ok: r.status === "ok" && r.receipt === "verified",
    at_ms: r.at_ms,
    agent: r.agent,
    model: r.model,
    in: r.prompt_tokens,
    out: r.completion_tokens,
    error_code: r.error_code,
    checks: v.checks,
    signed: v.receipt,
    receipt_id: r.receipt_id ?? null,
  };
}

// ---- sample data (mockup and browser preview) ----

const MIN = 60_000;
const HOUR = 60 * MIN;
const NOW = Date.UTC(2026, 11, 8, 9, 2, 0); // 8 Dec 2026, 14:32 IST

const ROWS: [string, string, number, Recent["result"]][] = [
  ["claude-code", "trishool/qwen3-coder-30b", 5300, "protected"],
  ["claude-code", "trishool/qwen3-coder-30b", 5200, "protected"],
  ["codex", "trishool/qwen3-27b", 11300, "protected"],
  ["claude-code", "trishool/qwen3-coder-30b", 4800, "checking"],
  ["opencode", "trishool/qwen3-27b", 7300, "protected"],
  ["codex", "trishool/qwen3-27b", 11000, "failed"],
  ["claude-code", "trishool/qwen3-coder-30b", 3900, "protected"],
  ["codex", "trishool/qwen3-27b", 6400, "protected"],
  ["opencode", "trishool/qwen3-27b", 2100, "error"],
  ["claude-code", "trishool/qwen3-coder-30b", 4400, "protected"],
];

const split = (tokens: number) => ({ in: Math.round(tokens * 0.72), out: tokens - Math.round(tokens * 0.72) });

export const sampleRecent: Recent[] = ROWS.map(([agent, model, tokens, result], i) => ({
  id: `req-${1000 - i}`,
  at_ms: NOW - i * 3 * MIN - (i % 3) * 17_000,
  agent,
  model,
  tokens,
  ...split(tokens),
  result,
}));

/** About 1,800 requests over the last 7 days, busier in working hours and growing through the week. */
function sampleHistory(): Recent[] {
  const out: Recent[] = [...sampleRecent];
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  let t = sampleRecent[sampleRecent.length - 1].at_ms;
  const start = NOW - 7 * 24 * HOUR;
  let i = 0;
  while (t > start) {
    const hourIst = (new Date(t).getUTCHours() + 5.5) % 24;
    const busy = hourIst >= 9 && hourIst <= 23 ? 1 : 0.15;
    const age = (NOW - t) / (7 * 24 * HOUR);
    t -= Math.round((2.2 * MIN) / (busy * (1.4 - age * 0.8)) * (0.4 + rnd()));
    const [agent, model] = ROWS[Math.floor(rnd() * ROWS.length)];
    const tokens = Math.round(1500 + rnd() * 10000);
    const r = rnd();
    out.push({ id: `req-${990 - i++}`, at_ms: t, agent, model, tokens, ...split(tokens), result: r < 0.002 ? "failed" : r < 0.004 ? "error" : "protected" });
  }
  return out;
}

let HISTORY: Recent[] | null = null;

export const AGENTS: AgentView[] = [
  { id: "claude-code", name: "Claude Code", installed: true, connected: true, after: "Restart claude", config_path: "~/.claude/settings.json" },
  { id: "codex", name: "Codex", installed: true, connected: true, after: "Restart codex", config_path: "~/.codex/config.toml" },
  { id: "opencode", name: "OpenCode", installed: true, connected: false, after: "Restart OpenCode", config_path: "~/.config/opencode/opencode.json" },
];

export function sample(phase: Phase, opts: { firstRun?: boolean } = {}): View {
  const on = phase === "protected";
  const notes: Record<Phase, string | null> = {
    off: null,
    verifying: "Checking the gateway's hardware proof",
    protected: null,
    failed: "The gateway's hardware proof did not match an approved release. Nothing was sent.",
    offline: "Can't reach the Trishool gateway. Your agents' requests are held until it's back.",
  };
  HISTORY ??= sampleHistory();
  return {
    phase,
    since_ms: on ? NOW - (MIN * 107 + 2_000) : null,
    now_ms: NOW,
    note: notes[phase],
    note_action: null,
    retry_at_ms: phase === "failed" ? NOW + 30_000 : null,
    verified: on ? { at_ms: NOW - MIN, summary: "TEE · Intel TDX (dstack-gcp-tdx) · GPUs: 8" } : null,
    account: opts.firstRun ? null : { name: "Trishool", key_last4: "9f2a" },
    endpoint: "http://127.0.0.1:8787",
    listening: true,
    network_access: false,
    token_masked: "sk-tri-local-••••••••••••",
    session: on || phase === "offline" ? { requests: 269, tokens: 435_000, protected_pct: 99 } : { requests: 0, tokens: 0, protected_pct: null },
    recent: on || phase === "offline" ? sampleRecent : [],
    history: opts.firstRun ? [] : HISTORY,
    agents: opts.firstRun ? AGENTS.map((a) => ({ ...a, connected: false })) : AGENTS,
    version: "0.1.0",
  };
}

export const SAMPLE_SETTINGS: SettingsView = {
  open_at_login: true,
  connect_on_launch: true,
  notifications: true,
  appearance: "system",
  port: 8787,
  allow_network_access: false,
  client_hosts: [],
};

const VERIFY_CHECKS: Check[] = [
  { title: "Genuine secure hardware", detail: "The hardware proof is signed by Intel and NVIDIA, and it checks out.", ok: true },
  { title: "Fresh proof, made for you", detail: "It answers a random challenge this app sent just now, so it can't be an old recording.", ok: true },
  { title: "Trishool's approved software", detail: "It runs exactly the release Trishool published, not a modified copy.", ok: true },
  { title: "Security patches up to date", detail: "The hardware reports its security firmware is current.", ok: true },
  { title: "Your prompts are sealed for it", detail: "The sealing key belongs to that proven hardware. Nobody in between, including Trishool, can read your prompts.", ok: true },
];

export function sampleVerification(failed?: boolean): VerificationView {
  const checks = failed
    ? VERIFY_CHECKS.map((c, i) =>
        i === 2
          ? { ...c, ok: false, detail: "The software it runs is not a release Trishool published. Nothing was sent." }
          : i > 2
            ? { ...c, ok: null, detail: "Not checked: an earlier check failed." }
            : c,
      )
    : VERIFY_CHECKS;
  return {
    ok: !failed,
    checked_at_ms: NOW - MIN,
    valid_until_ms: failed ? null : NOW + 59 * MIN,
    checks,
    details: failed
      ? []
      : [
          ["Hardware", "Intel TDX confidential VM (dstack-gcp-tdx) · GPUs: 8 NVIDIA, confidential computing on"],
          ["Security firmware", "Up to date"],
          ["Software release", "trishool-gateway 2026.12.1 · approved"],
          ["Release fingerprint", "a3f9c07d…5e1c90d2"],
          ["Sealing key", "9f3ac1e0…61b7a3e4"],
        ],
    summary: failed ? "" : "TEE · Intel TDX (dstack-gcp-tdx) · GPUs: 8",
    tee: !failed,
    trust: failed ? "" : "secure hardware (TEE)",
  };
}

const RECEIPT_CHECKS: Check[] = [
  { title: "Signed by the verified hardware", detail: "The signature comes from the same hardware the app proved.", ok: true },
  { title: "Matches what you sent", detail: "The fingerprint of your request matches the one in the receipt.", ok: true },
  { title: "Answer arrived unchanged", detail: "The fingerprint of the answer you got matches the signed one.", ok: true },
  { title: "Token counts are signed", detail: "9,412 in · 1,588 out, as counted on the hardware.", ok: true },
];

export function sampleReceipt(failed?: boolean): ReceiptModel {
  const checks = failed
    ? RECEIPT_CHECKS.map((c, i) =>
        i === 2 ? { ...c, ok: false, detail: "The answer you got doesn't match the one the hardware signed." } : i > 2 ? { ...c, ok: null, detail: "Not checked: an earlier check failed." } : c,
      )
    : RECEIPT_CHECKS;
  return {
    id: "req-994",
    receipt: failed ? "failed" : "verified",
    ok: !failed,
    at_ms: NOW - 16 * MIN,
    agent: "codex",
    model: "trishool/qwen3-27b",
    in: 9412,
    out: 1588,
    error_code: null,
    checks,
    signed: {
      v: 2,
      request_id: "req-994",
      model: "trishool/qwen3-27b",
      prompt_tokens: 9412,
      completion_tokens: 1588,
      request_hash: "5e1c…a90d",
      response_hash: "b7e0…2d38",
      signature: "ed25519:9c6e…41b8",
    },
  };
}

export const SAMPLE_NOW = NOW;
