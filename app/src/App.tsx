// The live window: the approved pages (proxy/Pages.tsx) wired to the background service through the
// store and the Tauri commands. Outside Tauri (a plain browser on `npm run dev`) it shows the sample
// view, so the screens can be checked without the proxy; ?phase=off|verifying|failed|offline and
// ?first=1 preview the other states there.
import type { ComponentChildren } from "preact";
import { Component } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { api, asProblem, inTauri } from "./api";
import {
  ActionsContext, AgentsPage, ConfirmDialog, KeyDialog, LocalApiDialog, OverviewPage, PAGES, ReceiptDialog, SettingsPage, Shell, TITLES, UsagePage,
  VerificationDialog, type Actions, type Page,
} from "./proxy/Pages";
import { loadSettings, init, refresh, refreshSoon, store, useStore } from "./store";
import { applyAppearance } from "./theme";
import type { Problem, Settings, Snapshot } from "./types";
import {
  fromLive, sample, SAMPLE_SETTINGS, sampleReceipt, sampleVerification, toReceipt, toRecent, type AgentView, type Phase, type ReceiptModel, type SettingsView, type View,
} from "./view";

type Dialog = { kind: "verify" } | { kind: "key" } | { kind: "localapi" } | { kind: "receipt"; r: ReceiptModel } | { kind: "reset" } | null;

/** Agents' own websites. The app opens only trishool.ai pages, so these are copied for the user to open. */
const AGENT_SITES: Record<string, string> = {
  "claude-code": "https://claude.com/product/claude-code",
  codex: "https://developers.openai.com/codex",
  opencode: "https://opencode.ai",
};

/** Keeps a bug in one page from blanking the window: that page says so; the sidebar still works. */
class Guard extends Component<{ name: string; children: ComponentChildren }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  componentDidCatch(error: Error) {
    console.error(`${this.props.name} page:`, error.message);
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div class="px-guard" role="alert">
        <b>{this.props.name} hit a problem. Nothing was changed.</b>
        <p>{this.state.error.message}</p>
        <button type="button" class="px-btn" onClick={() => this.setState({ error: null })}>Try again</button>
      </div>
    );
  }
}

const params = new URLSearchParams(location.search);
const previewPhase = (params.get("phase") as Phase | null) ?? (params.has("first") ? "off" : "protected");
const SAMPLE_TOKEN = "sk-tri-local-7Qm2xK9aP4wLr8Tz";

export function App() {
  const st = useStore();
  const [page, setPage] = useState<Page>((params.get("page") as Page | null) ?? "overview");
  const [dialog, setDialog] = useState<Dialog>(null);
  const [toast, setToast] = useState<{ text: string; bad?: boolean } | null>(null);
  const [agentState, setAgentState] = useState<Record<string, { busy?: boolean; error?: string }>>({});
  const [now, setNow] = useState(Date.now());
  const [previewSettings, setPreviewSettings] = useState<SettingsView>(SAMPLE_SETTINGS);

  useEffect(() => {
    init().then(() => applyAppearance(store.get().settings?.appearance ?? "system"));
  }, []);

  const view: View | null = useMemo(() => {
    if (!inTauri) return { ...sample(previewPhase, { firstRun: params.has("first") }) };
    return st.snap ? fromLive(st.snap, st.verification, st.usage, st.retryAt, now) : null;
  }, [st, now]);

  // The 1 s tick is only for the elapsed timer and the retry countdown.
  const ticking = inTauri && !!view && (view.phase === "protected" || view.retry_at_ms !== null);
  useEffect(() => {
    if (!ticking) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [ticking]);

  // The menu-bar item's "Settings…" opens that page.
  useEffect(() => {
    if (!inTauri) return;
    let un: (() => void) | undefined;
    import("@tauri-apps/api/event").then(({ listen }) => listen<string>("proxy://navigate", (e) => PAGES.includes(e.payload as Page) && setPage(e.payload as Page)).then((u) => (un = u)));
    return () => un?.();
  }, []);

  // ⌘1…4 switch pages, ⌘, opens Settings, Escape closes a dialog.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") return setDialog(null);
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
      const i = Number(e.key) - 1;
      if (i >= 0 && i < PAGES.length) {
        e.preventDefault();
        setPage(PAGES[i]);
      } else if (e.key === ",") {
        e.preventDefault();
        setPage("settings");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Agents are detected afresh whenever the Agents page opens.
  useEffect(() => {
    if (!inTauri || page !== "agents") return;
    api.agents().then((agents) => {
      const snap = store.get().snap;
      if (snap) store.set({ snap: { ...snap, agents } });
    }, () => {});
  }, [page]);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), toast.bad ? 6000 : 3000);
    return () => clearTimeout(t);
  }, [toast]);

  const say = (text: string) => setToast({ text });
  const fail = (e: unknown) => {
    const p = asProblem(e);
    setToast({ text: `${p.plain} ${p.action}`.trim(), bad: true });
  };
  const shown = (snap: Snapshot) => {
    store.set({ snap });
    refreshSoon();
  };
  const preview = (what: string) => say(`${what} works in the app. This is a preview with sample data.`);

  const settingsNow = (): Settings | null => store.get().settings;

  const saveSettings = async (patch: Partial<Settings>): Promise<Problem | null> => {
    const before = settingsNow() ?? (await loadSettings());
    if (!before) return { code: "no_settings", plain: "Settings couldn't be read.", action: "Try again." };
    const next = { ...before, ...patch };
    store.set({ settings: next });
    try {
      shown(await api.saveSettings(next));
      return null;
    } catch (e) {
      store.set({ settings: before });
      return asProblem(e);
    }
  };

  const setAgent = (id: string, s: { busy?: boolean; error?: string }) => setAgentState((m) => ({ ...m, [id]: s }));

  const connect = async (a: AgentView) => {
    const model = await api.defaultModel();
    if (!model) throw { code: "no_model", plain: "No sealed model is available for your key yet.", action: "Add your API key and turn on protection, then try again." };
    let plan = await api.planAgent(a.id, model);
    try {
      return await api.connectAgent(a.id, model, plan.revision);
    } catch (e) {
      if (asProblem(e).code !== "agent_file_changed") throw e;
      // The file changed between plan and connect (the agent saved it): plan once more, then give up.
      plan = await api.planAgent(a.id, model);
      return await api.connectAgent(a.id, model, plan.revision);
    }
  };

  const actions: Actions = {
    go: setPage,
    protect: (on) => {
      if (!inTauri) return preview("Protection");
      (on ? api.start() : api.stop()).then(shown, fail);
    },
    tryAgain: () => (inTauri ? api.start().then(shown, fail) : preview("Try again")),
    verifyAgain: () => (inTauri ? api.verifyAgain().then(shown, fail) : preview("Verify again")),
    openVerification: () => setDialog({ kind: "verify" }),
    openKey: () => setDialog({ kind: "key" }),
    openLocalApi: () => setDialog({ kind: "localapi" }),
    openReceipt: async (id) => {
      if (!inTauri) {
        const r = view?.history.find((x) => x.id === id);
        return setDialog({ kind: "receipt", r: { ...sampleReceipt(r?.result === "failed"), id, ...(r ? { at_ms: r.at_ms, agent: r.agent, model: r.model, in: r.in, out: r.out } : {}) } });
      }
      try {
        const v = await api.receipt(id);
        if (v) setDialog({ kind: "receipt", r: toReceipt(v) });
        else say("That request is no longer kept on this computer.");
      } catch (e) {
        fail(e);
      }
    },
    close: () => setDialog(null),
    copy: (text, what) => {
      navigator.clipboard.writeText(text).then(() => say(`${what} copied.`), () => fail({ code: "copy_failed", plain: "The clipboard couldn't be written.", action: "Try again." }));
    },
    revealToken: async () => {
      if (!inTauri) return SAMPLE_TOKEN;
      try {
        return await api.revealToken();
      } catch (e) {
        fail(e);
        return null;
      }
    },
    toggleAgent: async (a, on) => {
      if (!inTauri) return preview("Connecting agents");
      setAgent(a.id, { busy: true });
      try {
        shown(on ? await connect(a) : await api.disconnectAgent(a.id));
        setAgent(a.id, {});
        if (a.after) say(`${a.name} ${on ? "connected" : "disconnected"}. ${a.after}`);
      } catch (e) {
        const p = asProblem(e);
        setAgent(a.id, { error: `${p.plain} ${p.action}`.trim() });
      }
    },
    agentSite: (id) => {
      const url = AGENT_SITES[id];
      if (url) navigator.clipboard.writeText(url).then(() => say(`Website link copied: ${url}`), () => say(url));
    },
    link: (url) => {
      if (!inTauri) return void window.open(url, "_blank", "noopener");
      api.openUrl(url).catch(fail);
    },
    saveKey: async (key) => {
      if (!inTauri) {
        preview("Saving a key");
        return null;
      }
      try {
        shown(await api.signIn(key));
        setDialog(null);
        api.start().then(shown, fail);
        return null;
      } catch (e) {
        return asProblem(e);
      }
    },
    signOut: () => {
      if (!inTauri) return preview("Removing the key");
      api.signOut().then((s) => {
        shown(s);
        setDialog(null);
        say("API key removed from this computer.");
      }, fail);
    },
    saveLocalApi: async ({ port, allow_network_access, client_hosts }) => {
      if (!inTauri) {
        setPreviewSettings((s) => ({ ...s, port, allow_network_access, client_hosts }));
        setDialog(null);
        return null;
      }
      const cur = settingsNow();
      const loopback = !cur || /^(127\.|::1$|localhost$)/.test(cur.listen_address);
      // Other devices need a non-loopback bind; switching it off leaves the address (the core binds loopback then).
      const listen_address = allow_network_access && loopback ? "0.0.0.0" : (cur?.listen_address ?? "127.0.0.1");
      const p = await saveSettings({ port, allow_network_access, client_hosts, listen_address });
      if (!p) {
        setDialog(null);
        say("Local API settings saved.");
      }
      return p;
    },
    rotateToken: async () => {
      if (!inTauri) return null;
      try {
        shown(await api.rotateToken());
        return null;
      } catch (e) {
        return asProblem(e);
      }
    },
    setSetting: async (patch) => {
      if (patch.appearance) applyAppearance(patch.appearance);
      if (!inTauri) return setPreviewSettings((s) => ({ ...s, ...patch }));
      const p = await saveSettings(patch);
      if (p) {
        fail(p);
        applyAppearance(store.get().settings?.appearance ?? "system");
      }
    },
    exportUsage: async (format) => {
      if (!inTauri) return preview("Export");
      try {
        const saved = await api.exportUsage(await api.exportPath(format), format);
        say(`Saved to Downloads: ${saved.split(/[\\/]/).pop()}`);
      } catch (e) {
        fail(e);
      }
    },
    saveReceipt: async (id) => {
      if (!inTauri) return preview("Saving a receipt");
      try {
        const saved = await api.saveReceipt(id);
        say(`Saved to Downloads: ${saved.split(/[\\/]/).pop()}`);
      } catch (e) {
        fail(e);
      }
    },
    resetSettings: () => setDialog({ kind: "reset" }),
    checkUpdates: () => say("This build doesn't check for updates yet. New versions are announced on trishool.ai."),
    usage: inTauri ? (limit, before) => api.usage(limit, before).then((rs) => rs.map(toRecent)) : undefined,
    agentState,
  };

  const doReset = async () => {
    setDialog(null);
    if (!inTauri) return preview("Reset");
    try {
      shown(await api.resetSettings());
      const s = await loadSettings();
      applyAppearance(s?.appearance ?? "system");
      say("Settings reset. Your key and usage are kept.");
    } catch (e) {
      fail(e);
    }
  };

  if (!view) {
    return (
      <div class="px-boot" data-tauri-drag-region>
        {st.boot ? (
          <div>
            <b>Trishool Proxy couldn't start.</b>
            {st.boot.plain} {st.boot.action}
            <div style={{ marginTop: "14px" }}><button type="button" class="px-btn" onClick={refresh}>Try again</button></div>
          </div>
        ) : null}
      </div>
    );
  }

  const settings: SettingsView = inTauri ? (st.settings ?? SAMPLE_SETTINGS) : previewSettings;
  const body: Record<Page, ComponentChildren> = {
    overview: <OverviewPage view={view} />,
    agents: <AgentsPage view={view} />,
    usage: <UsagePage view={view} />,
    settings: <SettingsPage view={view} settings={settings} />,
  };

  return (
    <ActionsContext.Provider value={actions}>
      <Shell view={view} page={page}>
        <Guard key={page} name={TITLES[page]}>{body[page]}</Guard>
      </Shell>
      {dialog?.kind === "verify" && (
        <VerificationDialog
          v={inTauri ? st.verification : sampleVerification(view.phase === "failed")}
          retry_at_ms={view.retry_at_ms}
          now_ms={view.now_ms}
        />
      )}
      {dialog?.kind === "key" && <KeyDialog signedIn={!!view.account} />}
      {dialog?.kind === "localapi" && <LocalApiDialog settings={settings} />}
      {dialog?.kind === "receipt" && <ReceiptDialog r={dialog.r} />}
      {dialog?.kind === "reset" && (
        <ConfirmDialog
          title="Reset settings?"
          sub="This turns protection off, disconnects your agents and restores the default settings. Your API key and usage history are kept."
          confirm="Reset"
          onConfirm={doReset}
        />
      )}
      {toast && <div class={`px-toast${toast.bad ? " px-toast--bad" : ""}`} role="status">{toast.text}</div>}
    </ActionsContext.Provider>
  );
}
