// Typed wrappers over the Tauri commands in src-tauri/src/lib.rs (one per Service method, plus a few
// app helpers). Every failure arrives as a Problem {code, plain, action}. Outside Tauri (a plain browser
// on `npm run dev`) there is no backend: the window shows the sample view instead (see store.ts).
// Argument names are camelCase here; Tauri maps them to the Rust snake_case parameters.

import type { AgentInfo, AgentPlan, ModelInfo, Problem, ReceiptView, Settings, Snapshot, UsageRecord, Verification } from "./types";

export const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) throw asProblem({ code: "no_backend", plain: "This is a preview without the proxy running.", action: "Open the Trishool Proxy app." });
  try {
    const { invoke } = await import("@tauri-apps/api/core");
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw asProblem(e);
  }
}

/** Every failure reaches the UI as a Problem: what happened and what to do. */
export function asProblem(e: unknown): Problem {
  if (e && typeof e === "object" && "plain" in e) return e as Problem;
  return { code: "unexpected", plain: String(e), action: "Try again. If it keeps happening, restart the app." };
}

export const api = {
  snapshot: () => call<Snapshot>("snapshot"),
  verification: () => call<Verification | null>("verification"),
  nextRetry: () => call<number | null>("next_retry"),
  serve: () => call<Snapshot>("serve"),
  stopServing: () => call<Snapshot>("stop_serving"),
  start: () => call<Snapshot>("start"),
  verifyAgain: () => call<Snapshot>("verify_again"),
  stop: () => call<Snapshot>("stop"),
  signIn: (apiKey: string) => call<Snapshot>("sign_in", { apiKey }),
  signOut: () => call<Snapshot>("sign_out"),
  revealToken: (agent?: string) => call<string | null>("reveal_token", { agent: agent ?? null }),
  rotateToken: (agent?: string) => call<Snapshot>("rotate_token", { agent: agent ?? null }),
  settings: () => call<Settings>("settings"),
  saveSettings: (settings: Settings) => call<Snapshot>("save_settings", { settings }),
  resetSettings: () => call<Snapshot>("reset_settings"),
  models: (refresh = false) => call<ModelInfo[]>("models", { refresh }),
  usage: (limit: number, beforeMs?: number | null) => call<UsageRecord[]>("usage", { limit, beforeMs: beforeMs ?? null }),
  receipt: (id: string) => call<ReceiptView | null>("receipt", { id }),
  saveReceipt: (id: string) => call<string>("save_receipt", { id }),
  exportUsage: (path: string, format: "csv" | "json") => call<string>("export_usage", { path, format }),
  clearUsage: () => call<void>("clear_usage"),
  agents: () => call<AgentInfo[]>("agents"),
  defaultModel: () => call<string | null>("default_model"),
  planAgent: (id: string, model: string) => call<AgentPlan>("plan_agent", { id, model }),
  connectAgent: (id: string, model: string, revision: string) => call<Snapshot>("connect_agent", { id, model, revision }),
  disconnectAgent: (id: string) => call<Snapshot>("disconnect_agent", { id }),
  downloadsDir: () => call<string>("downloads_dir"),
  /** A new dated file in Downloads for an export. */
  exportPath: (format: "csv" | "json") => call<string>("export_path", { format }),
  /** Opens trishool.ai pages only (the backend refuses anything else). */
  openUrl: (url: string) => call<void>("open_url", { url }),
};
