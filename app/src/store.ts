// The window's one store: loaded once at launch, kept in memory, so a page you come back to shows
// the last-known data at once. The backend says "proxy://changed" whenever something shown changed;
// the store then re-reads (debounced). No polling.

import { useEffect, useState } from "preact/hooks";
import { api, asProblem, inTauri } from "./api";
import type { Problem, Settings, Snapshot, UsageRecord, Verification } from "./types";

export type Store = {
  snap: Snapshot | null;
  verification: Verification | null;
  settings: Settings | null;
  /** Every kept request, newest first (the service keeps at most 5,000). */
  usage: UsageRecord[];
  retryAt: number | null;
  /** The first load failed (the service couldn't open). */
  boot: Problem | null;
};

/** The service keeps at most this many requests in memory. */
export const USAGE_KEPT = 5000;

let state: Store = { snap: null, verification: null, settings: null, usage: [], retryAt: null, boot: null };
const subs = new Set<() => void>();

export const store = {
  get: () => state,
  set(patch: Partial<Store>) {
    state = { ...state, ...patch };
    subs.forEach((f) => f());
  },
};

export function useStore(): Store {
  const [, bump] = useState(0);
  useEffect(() => {
    const f = () => bump((n) => n + 1);
    subs.add(f);
    return () => void subs.delete(f);
  }, []);
  return state;
}

export async function refresh() {
  try {
    const [snap, verification, retryAt, usage] = await Promise.all([api.snapshot(), api.verification(), api.nextRetry(), api.usage(USAGE_KEPT)]);
    store.set({ snap, verification, retryAt, usage, boot: null });
  } catch (e) {
    if (!state.snap) store.set({ boot: asProblem(e) });
  }
}

let timer: ReturnType<typeof setTimeout> | undefined;
/** Many changes in a burst become one re-read. */
export function refreshSoon() {
  clearTimeout(timer);
  timer = setTimeout(refresh, 120);
}

export async function loadSettings() {
  try {
    store.set({ settings: await api.settings() });
  } catch {
    // The page shows the last-known settings; refresh() reports a service that won't open.
  }
  return state.settings;
}

/** Loads everything once and starts listening. Outside Tauri there is nothing to load. */
export async function init() {
  if (!inTauri) return;
  const { listen } = await import("@tauri-apps/api/event");
  await listen("proxy://changed", refreshSoon);
  await Promise.all([refresh(), loadSettings()]);
}
