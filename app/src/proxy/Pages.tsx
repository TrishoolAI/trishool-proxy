// The window's pages, drawn from a View (view.ts). Only what an end user needs: are my requests
// protected, where do my tools connect, which agents use it, what did I use. Boxes, proofs, tickets and
// hashes live in the background service and are never shown here.
//
// Buttons call the Actions in context. The live app (App.tsx) provides them; the mockup doesn't, so
// there every button is a no-op and the same pages draw the approved screens from sample data.
import type { ComponentChildren } from "preact";
import { createContext } from "preact";
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Mark } from "../icons";
import * as Icon from "./sf";
import type { AgentView, Check, Phase, ReceiptModel, Recent, SettingsView, VerificationView, View } from "../view";
import { SAMPLE_SETTINGS, sampleReceipt, sampleVerification } from "../view";
import type { Problem } from "../types";

export type Page = "overview" | "agents" | "usage" | "settings";

/** What the pages can ask for. Every method is optional to implement: the default does nothing. */
export type Actions = {
  go(page: Page): void;
  /** Turn protection on or off. */
  protect(on: boolean): void;
  tryAgain(): void;
  verifyAgain(): void;
  openVerification(): void;
  openKey(): void;
  openLocalApi(): void;
  openReceipt(id: string): void;
  close(): void;
  copy(text: string, what: string): void;
  /** The whole local token, only when asked. */
  revealToken(): Promise<string | null>;
  toggleAgent(agent: AgentView, on: boolean): void;
  agentSite(id: string): void;
  link(url: string): void;
  saveKey(key: string): Promise<Problem | null>;
  signOut(): void;
  saveLocalApi(next: { port: number; allow_network_access: boolean; client_hosts: string[] }): Promise<Problem | null>;
  rotateToken(): Promise<Problem | null>;
  setSetting(patch: Partial<SettingsView>): void;
  exportUsage(format: "csv" | "json"): void;
  saveReceipt(id: string): void;
  resetSettings(): void;
  checkUpdates(): void;
  /** One page of usage history, newest first, before `before_ms`. Absent: pages come from view.history. */
  usage?: (limit: number, before_ms: number | null) => Promise<Recent[]>;
  /** Busy agent switches and their last plain error. */
  agentState?: Record<string, { busy?: boolean; error?: string }>;
};

const noop = () => {};
const none = () => Promise.resolve(null);
export const NO_ACTIONS: Actions = {
  go: noop, protect: noop, tryAgain: noop, verifyAgain: noop, openVerification: noop, openKey: noop, openLocalApi: noop, openReceipt: noop,
  close: noop, copy: noop, revealToken: none, toggleAgent: noop, agentSite: noop, link: noop, saveKey: none, signOut: noop, saveLocalApi: none,
  rotateToken: none, setSetting: noop, exportUsage: noop, saveReceipt: noop, resetSettings: noop, checkUpdates: noop,
};
export const ActionsContext = createContext<Actions>(NO_ACTIONS);
const useActions = () => useContext(ActionsContext);

/** Trishool pages the window links to. */
export const LINKS = { keys: "https://trishool.ai/", docs: "https://trishool.ai/" };

const NAV: { id: Page; name: string; icon: (p: { size?: number }) => preact.JSX.Element }[] = [
  { id: "overview", name: "Overview", icon: Icon.Grid },
  { id: "agents", name: "Agents", icon: Icon.Terminal },
  { id: "usage", name: "Usage", icon: Icon.Chart },
  { id: "settings", name: "Settings", icon: Icon.Gear },
];
export const PAGES: Page[] = NAV.map((n) => n.id);
export const TITLES: Record<Page, string> = { overview: "Overview", agents: "Agents", usage: "Usage", settings: "Settings" };
const SUBS: Record<Page, string> = {
  overview: "Private AI for your tools and agents, sealed on this computer.",
  agents: "Point your coding agents at private AI with one switch.",
  usage: "Every request, kept on this computer. Counts only, never content.",
  settings: "How the app starts, connects and looks.",
};

// ---- small helpers ----
/** Lets ids, model names and URLs break after / . _ - : instead of mid-word (Unclog's soft.tsx idea). */
export function soft(text: string) {
  const out: (string | preact.JSX.Element)[] = [];
  for (const part of text.split(/(?<=[/._:-])/)) {
    if (out.length) out.push(<wbr />);
    out.push(part);
  }
  return out;
}

/** Times show in this zone. The mockup's sample data is in IST; the app uses the computer's own zone. */
let TZ: string | undefined = "Asia/Kolkata";
export function useLocalTime() {
  TZ = undefined;
}
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const tokens = (v: number) => (v >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : v >= 1e3 ? `${(v / 1e3).toFixed(v >= 1e5 ? 0 : 1)}K` : String(v));
const hm = (ms: number) => new Date(ms).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: TZ });
const day = (ms: number) => new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: TZ });
function elapsed(ms: number) {
  const s = Math.max(0, Math.floor(ms / 1000));
  return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((v) => String(v).padStart(2, "0")).join(":");
}
/** Minutes the display zone is ahead of UTC at `ms`. */
function tzOffsetMin(ms: number) {
  if (!TZ) return -new Date(ms).getTimezoneOffset();
  const p: Record<string, string> = {};
  for (const x of new Intl.DateTimeFormat("en-US", { timeZone: TZ, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric" }).formatToParts(ms)) p[x.type] = x.value;
  return Math.round((Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - Math.floor(ms / 1000) * 1000) / MIN);
}
function startOfDay(ms: number) {
  const off = tzOffsetMin(ms) * MIN;
  return Math.floor((ms + off) / DAY) * DAY - off;
}
const AGENT_NAME: Record<string, string> = { "claude-code": "Claude Code", codex: "Codex", opencode: "OpenCode", default: "Local API" };
const agentName = (id: string) => AGENT_NAME[id] ?? id;
const AGENT_INITIALS: Record<string, string> = { "claude-code": "CC", codex: "CX", opencode: "OC" };

export function State({ tone, text }: { tone: "ok" | "wait" | "bad" | "off"; text: string }) {
  return (
    <span class={`px-state px-state--${tone}`}>
      <i />
      {text}
    </span>
  );
}
const RESULT: Record<Recent["result"], [tone: "ok" | "wait" | "bad", text: string]> = {
  protected: ["ok", "Protected"],
  checking: ["wait", "Checking"],
  failed: ["bad", "Not verified"],
  error: ["bad", "Failed"],
};

export function Switch({ on, big, disabled, label, onClick }: { on: boolean; big?: boolean; disabled?: boolean; label: string; onClick?: () => void }) {
  return <button type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled} class={`px-switch${big ? " px-switch--lg" : ""}`} onClick={onClick} />;
}

function Card(props: { title?: string; desc?: string; adorn?: ComponentChildren; act?: ComponentChildren; class?: string; children: ComponentChildren }) {
  return (
    <section class={`px-card ${props.class ?? ""}`}>
      {props.title && (
        <header class="px-card__head">
          <h2 class="px-card__title">
            {props.title}
            {props.adorn}
          </h2>
          {props.desc && <p class="px-card__desc">{props.desc}</p>}
          {props.act && <div class="px-card__act">{props.act}</div>}
        </header>
      )}
      {props.children}
    </section>
  );
}

function AgentMark({ id }: { id: string }) {
  return <span class={`px-agent px-agent--${id}`} aria-hidden="true">{AGENT_INITIALS[id] ?? id.slice(0, 2).toUpperCase()}</span>;
}

// ---- shell ----
export function Shell({ view, page, children }: { view: View; page: Page; children: ComponentChildren }) {
  const act = useActions();
  const on = view.phase === "protected";
  const busy = on || view.phase === "verifying";
  return (
    <div class="px">
      <nav class="px-side" aria-label="Main navigation">
        <div class="px-drag" data-tauri-drag-region />
        <div class="px-brand">
          <span class="px-brand__mark"><Mark size={22} /></span>
          <span class="px-brand__text">
            <b>Trishool Proxy</b>
            <small>by Trishool</small>
          </span>
        </div>
        {NAV.map((n, i) => (
          <button type="button" class="px-nav" aria-current={page === n.id ? "page" : undefined} onClick={() => act.go(n.id)}>
            <n.icon size={17} />
            <span class="px-nav__label">{n.name}</span>
            <kbd>⌘{i + 1}</kbd>
          </button>
        ))}
        <div class="px-side__foot">
          <i class={on ? "on" : ""} />
          <span class="px-side__word">{on ? "Protected" : PHASE_TITLE[view.phase]}</span>
          <span class="px-side__ver">v{view.version}</span>
        </div>
      </nav>
      <main class="px-main">
        <header class="px-head">
          <div class="px-head__text"><h1>{TITLES[page]}</h1><p>{SUBS[page]}</p></div>
          {page !== "overview" && (
            <span class="px-head__state">
              <span style={{ color: on ? "var(--signal-text)" : "var(--fg-muted)" }}>{on ? "Protected" : PHASE_TITLE[view.phase]}</span>
              <Switch on={busy} label="Protection" disabled={!view.account} onClick={() => act.protect(!busy)} />
            </span>
          )}
        </header>
        {children}
      </main>
    </div>
  );
}

// ---- Overview ----
const PHASE_TITLE: Record<Phase, string> = {
  off: "Not protected",
  verifying: "Verifying",
  protected: "Protected",
  failed: "Verification failed",
  offline: "Offline",
};
const TRACKS = [
  "17 03 03 00 f4  9f3a c1e0 7b42 d5a8 0e6f 2c91 4d17 e8b3 5a0c f9d2 61b7 a3e4 b8c5 0f2e 93d1",
  "e2e-req-v1  4d17 e8b3 5a0c f9d2 61b7 a3e4 b8c5 0f2e 93d1 7a46 e5b0 1c8d 2e7f a94b 6d03",
  "6d03 c1e8 5f27 b6a9 70d2 3b8e c4f1 a90d 1e6c 8b35 e1a7 5c09 f38d 2b64 d0e7 4a1f 6b0c",
  "sealed 1088  e1a7 5c09 f38d 2b64 d0e7 4a1f 6b0c 8e52 1d9f a7c3 3e08 f5b4 c3d6 4f81 b2a0",
  "b2a0 7e95 0d1b 9c6e 18e4 a0f7 5b3c d29a 6c04 e7f1 8d2b f6c0 3a17 e94d b5c8 02a6 5f7e",
  "e2e-stream-v1  b5c8 02a6 5f7e 1b93 c80a d4e2 76b1 3d0c 9e21 4fb7 a6d5 0c83 e2f9 71b4",
  "9e21 4fb7 a6d5 0c83 e2f9 71b4 5d0e 8ac6 3f92 b7e0 6a1d c95f 2d38 f04b 81c7 e6a2 5b9d",
  "81c7 e6a2 5b9d 1f74 c0e3 a8d6 4e27 9b1c d5f0 3c68 7e4a f2c4 0b9e 6d17 a3e8 5c02 e9b1",
];

function Protection({ view, onInfo }: { view: View; onInfo?: boolean }) {
  const act = useActions();
  const p = view.phase;
  const cls = p === "protected" ? "px-prot--on" : p === "failed" || p === "offline" ? "px-prot--bad" : p === "verifying" ? "px-prot--wait" : "";
  const icon = p === "protected" ? <Icon.ShieldCheck size={24} /> : p === "verifying" ? <Icon.Progress size={24} class="px-spin" /> : p === "offline" ? <Icon.WifiSlash size={24} /> : p === "failed" ? <Icon.ShieldAlert size={24} /> : <Icon.ShieldSlash size={24} />;
  const retryIn = view.retry_at_ms !== null ? Math.max(0, Math.ceil((view.retry_at_ms - view.now_ms) / 1000)) : null;
  const busy = p === "protected" || p === "verifying";
  return (
    <section class={`px-card px-prot ${cls}`} aria-label="Protection status">
      {p === "protected" && (
        <div class="px-prot__tracks" aria-hidden="true">
          {TRACKS.map((t) => <span>{t}   {t}</span>)}
        </div>
      )}
      <div class="px-prot__top">
        <div>
          <div class="px-prot__title">
            {icon}
            {PHASE_TITLE[p]}
          </div>
          {p === "protected" && view.since_ms && <div class="px-prot__time">{elapsed(view.now_ms - view.since_ms)}</div>}
          {p === "protected" && view.verified && <p class="px-prot__sub">Verified {hm(view.verified.at_ms)}{view.verified.summary ? ` · ${view.verified.summary}` : ""}</p>}
          {view.note && <p class="px-prot__sub">{p === "verifying" ? `${view.note}…` : view.note}</p>}
          {retryIn !== null ? (
            <p class="px-prot__sub" style={{ marginTop: "2px" }}>{retryIn > 0 ? `Retrying in ${retryIn} s…` : "Retrying…"}</p>
          ) : (
            p !== "verifying" && view.note && view.note_action && <p class="px-prot__sub" style={{ marginTop: "2px" }}>{view.note_action}</p>
          )}
        </div>
        {view.account && <Switch on={busy} big label="Protection" onClick={() => act.protect(!busy)} />}
      </div>
      <div class="px-prot__foot">
        {view.account ? (
          <>
            <button type="button" class="px-acct" aria-label="Account" onClick={act.openKey}>
              <span class="px-acct__mark"><Mark size={13} /></span>
              {view.account.name}
              <span class="px-mono px-faint" style={{ fontSize: "12px" }}>••{view.account.key_last4}</span>
              <Icon.ChevronDown size={14} />
            </button>
            {(p === "failed" || p === "offline") && <button type="button" class="px-btn" onClick={act.tryAgain}>Try again</button>}
            <button type="button" class="px-icon" aria-label="Privacy verification" data-on={onInfo} onClick={act.openVerification}>
              <Icon.Info size={16} />
            </button>
          </>
        ) : (
          <button type="button" class="px-btn px-btn--primary" onClick={act.openKey}><Icon.Plus size={15} />Add API key…</button>
        )}
      </div>
    </section>
  );
}

function Session({ view }: { view: View }) {
  const active = view.phase === "protected" || view.phase === "offline";
  const s = view.session;
  return (
    <Card title="Current session">
      <div class="px-stats">
        <div class="px-stat"><span>Requests</span><b>{active ? s.requests.toLocaleString() : "—"}</b></div>
        <div class="px-stat"><span>Tokens</span><b>{active ? tokens(s.tokens) : "—"}</b></div>
        <div class="px-stat"><span>Verified</span><b>{active && s.protected_pct !== null ? `${s.protected_pct}%` : "—"}</b></div>
      </div>
    </Card>
  );
}

function GetStarted() {
  return (
    <Card title="Get started">
      <ol class="px-steps">
        <li><em>1.</em><span><b>Add your API key.</b> Paste the key from your Trishool dashboard. It stays in this computer's keychain.</span></li>
        <li><em>2.</em><span><b>Turn on protection.</b> The app checks the gateway's hardware proof before anything is sent.</span></li>
        <li><em>3.</em><span><b>Connect an agent.</b> Point Claude Code, Codex or OpenCode at your Local API with one switch.</span></li>
      </ol>
    </Card>
  );
}

function LocalApi({ view }: { view: View }) {
  const act = useActions();
  const [shown, setShown] = useState<string | null>(null);
  const available = view.phase === "protected" && view.listening;
  // A new masked token (rotated) hides a token that was shown.
  useEffect(() => setShown(null), [view.token_masked]);
  const copyToken = async () => {
    const t = shown ?? (await act.revealToken());
    if (t) act.copy(t, "API token");
  };
  const toggle = async () => setShown(shown ? null : await act.revealToken());
  return (
    <Card
      title="Local API"
      adorn={<>
        <span class="px-icon px-icon--ghost" aria-label="Examples"><Icon.Question size={15} /></span>
        <State tone={available ? "ok" : "off"} text={available ? "Available" : "Unavailable"} />
      </>}
      desc="Use private AI in your tools."
      act={<button type="button" class="px-icon" aria-label="Local API settings" onClick={act.openLocalApi}><Icon.Sliders size={16} /></button>}
    >
      <div class="px-well">
        <span class="px-well__label">Endpoint</span>
        <div class="px-well__row">
          <span class="px-mono px-select-text" style={{ flex: 1 }}>{soft(view.endpoint)}</span>
          <button type="button" class="px-icon px-icon--ghost" aria-label="Copy endpoint" onClick={() => act.copy(view.endpoint, "Endpoint")}><Icon.Copy size={15} /></button>
        </div>
      </div>
      <div class="px-well">
        <span class="px-well__label">API token</span>
        <div class="px-well__row">
          <span class="px-mono px-select-text" style={{ flex: 1 }}>{shown ?? view.token_masked}</span>
          <button type="button" class="px-icon px-icon--ghost" aria-label={shown ? "Hide token" : "Show token"} onClick={toggle}>{shown ? <Icon.EyeSlash size={15} /> : <Icon.Eye size={15} />}</button>
          <button type="button" class="px-icon px-icon--ghost" aria-label="Copy token" onClick={copyToken}><Icon.Copy size={15} /></button>
        </div>
      </div>
    </Card>
  );
}

function AgentRow({ a, compact }: { a: AgentView; compact?: boolean }) {
  const act = useActions();
  const st = act.agentState?.[a.id] ?? {};
  const state = st.busy ? <State tone="wait" text={a.connected ? "Disconnecting" : "Connecting"} /> : a.connected ? <State tone="ok" text="Connected" /> : a.installed ? <State tone="off" text="Not connected" /> : <State tone="off" text="Not detected" />;
  const body = (
    <>
      <AgentMark id={a.id} />
      <span class="px-row__name">
        {a.name}
        {state}
        {!compact && a.installed && <span class="px-row__detail" title={a.config_path}>{soft(a.config_path)}{a.connected && a.after ? ` · ${a.after}` : ""}</span>}
        {st.error && <span class="px-row__detail px-row__detail--bad" role="alert">{st.error}</span>}
      </span>
      {a.installed ? (
        <Switch on={a.connected} disabled={st.busy} label={`${a.name} connection`} onClick={() => act.toggleAgent(a, !a.connected)} />
      ) : (
        <button type="button" class="px-btn" onClick={() => act.agentSite(a.id)}>Website<Icon.External size={13} /></button>
      )}
    </>
  );
  return compact ? <div class="px-row">{body}</div> : <div class="px-item">{body}</div>;
}

function Agents({ view }: { view: View }) {
  const act = useActions();
  const installed = view.agents.filter((a) => a.installed);
  return (
    <Card title="Agents" desc="Use private AI in your agents." act={<button type="button" class="px-btn" onClick={() => act.go("agents")}>View all</button>}>
      {installed.length ? <div class="px-rows">{installed.map((a) => <AgentRow a={a} compact />)}</div> : <div class="px-empty" style={{ minHeight: "60px" }}>No coding agents found on this computer.</div>}
    </Card>
  );
}

function UseRow({ r }: { r: Recent }) {
  const act = useActions();
  const [tone, text] = RESULT[r.result];
  return (
    <div class="px-use" role="button" tabIndex={0} onClick={() => act.openReceipt(r.id)} onKeyDown={(e) => e.key === "Enter" && act.openReceipt(r.id)}>
      <div class="px-use__who">{agentName(r.agent)}<State tone={tone} text={text} /></div>
      <div class="px-use__num">{tokens(r.tokens)}<small>tokens</small></div>
      <div class="px-use__when">{day(r.at_ms)}<small>{hm(r.at_ms)}</small></div>
      <div class="px-use__model" title={r.model}>{soft(r.model)}</div>
    </div>
  );
}

function RecentUsage({ view }: { view: View }) {
  const act = useActions();
  const empty = view.phase === "off" ? "Turn on protection to start a session." : view.account ? "No requests in this session yet." : "Requests appear here once you're protected.";
  return (
    <Card title="Recent usage" desc="Latest requests in this session." act={<button type="button" class="px-btn" onClick={() => act.go("usage")}>View all</button>} class="px-recent">
      {view.recent.length ? <div class="px-list">{view.recent.slice(0, 8).map((r) => <UseRow r={r} />)}</div> : <div class="px-empty">{empty}</div>}
    </Card>
  );
}

export function OverviewPage({ view }: { view: View }) {
  return (
    <div class="px-grid">
      <Protection view={view} />
      {view.account ? <Session view={view} /> : <GetStarted />}
      <div class="px-col">
        <LocalApi view={view} />
        <Agents view={view} />
      </div>
      <RecentUsage view={view} />
    </div>
  );
}

/** Just the protection card, for the states strip. */
export function ProtectionOnly({ view }: { view: View }) {
  return <Protection view={view} />;
}

// ---- Agents page ----
export function AgentsPage({ view }: { view: View }) {
  const installed = view.agents.filter((a) => a.installed);
  const missing = view.agents.filter((a) => !a.installed);
  return (
    <div class="px-page">
      <section class="px-section">
        <h2>Detected <small>{installed.filter((a) => a.connected).length} connected</small></h2>
        {installed.length ? <div class="px-group">{installed.map((a) => <AgentRow a={a} />)}</div> : <div class="px-group"><div class="px-empty" style={{ minHeight: "72px" }}>No coding agents found on this computer.</div></div>}
      </section>
      {missing.length > 0 && (
        <section class="px-section">
          <h2>Not detected</h2>
          <div class="px-group">{missing.map((a) => <AgentRow a={a} />)}</div>
        </section>
      )}
      <p class="px-note">
        Connecting points the agent at your Local API with its own token. Disconnecting puts back the settings it had before and keeps any edits you made since. Restart the agent after either.
      </p>
    </div>
  );
}

// ---- Usage page ----
type Span = "today" | "7d" | "30d";
const SPANS: Record<Span, { n: number; size: number; label: string; name: string }> = {
  today: { n: 24, size: HOUR, label: "per hour, today", name: "Today" },
  "7d": { n: 21, size: 8 * HOUR, label: "per 8 hours, last 7 days", name: "7 days" },
  "30d": { n: 30, size: DAY, label: "per day, last 30 days", name: "30 days" },
};
const PAGE_SIZE = 10;

/** Up to `limit + 1` matching records before `before` (the extra one says there's a next page). */
async function pageOf(src: (limit: number, before: number | null) => Promise<Recent[]>, before: number | null, keep: (r: Recent) => boolean, from: number, limit: number) {
  const out: Recent[] = [];
  let cursor = before;
  for (;;) {
    const batch = await src(200, cursor);
    for (const r of batch) {
      if (r.at_ms < from) return out;
      if (keep(r)) out.push(r);
      if (out.length > limit) return out;
    }
    if (batch.length < 200) return out;
    cursor = batch[batch.length - 1].at_ms;
  }
}

function Select({ value, options, all, onChange }: { value: string; options: [string, string][]; all: string; onChange: (v: string) => void }) {
  return (
    <label class="px-select">
      <select value={value} onChange={(e) => onChange((e.target as HTMLSelectElement).value)}>
        <option value="">{all}</option>
        {options.map(([v, name]) => <option value={v}>{name}</option>)}
      </select>
      <Icon.ChevronDown size={14} />
    </label>
  );
}

export function UsagePage({ view }: { view: View }) {
  const act = useActions();
  const [agent, setAgent] = useState("");
  const [model, setModel] = useState("");
  const [span, setSpan] = useState<Span>("7d");
  const [metric, setMetric] = useState<"tokens" | "requests">("tokens");
  const sp = SPANS[span];
  // Today runs from midnight; 7 and 30 days end with the bucket that holds "now".
  const today = startOfDay(view.now_ms);
  const from = span === "today" ? today : today + Math.floor((view.now_ms - today) / sp.size) * sp.size - (sp.n - 1) * sp.size;
  const keep = (r: Recent) => (!agent || r.agent === agent) && (!model || r.model === model);
  const rows = useMemo(() => view.history.filter((r) => r.at_ms >= from && keep(r)), [view.history, from, agent, model]);
  const agents = useMemo(() => [...new Set(view.history.map((r) => r.agent))].sort().map((a): [string, string] => [a, agentName(a)]), [view.history]);
  const models = useMemo(() => [...new Set(view.history.map((r) => r.model))].sort().map((m): [string, string] => [m, m]), [view.history]);

  // Totals
  const failed = rows.filter((r) => r.result === "error").length;
  const tin = rows.reduce((n, r) => n + r.in, 0);
  const tout = rows.reduce((n, r) => n + r.out, 0);
  const answered = rows.length - failed;
  const verified = rows.filter((r) => r.result === "protected").length;
  const pct = answered ? Math.floor((verified / answered) * 100) : null;

  // Chart buckets
  const bars = new Array<number>(sp.n).fill(0);
  for (const r of rows) {
    const i = Math.floor((r.at_ms - from) / sp.size);
    if (i >= 0 && i < sp.n) bars[i] += metric === "tokens" ? r.tokens : 1;
  }
  const max = Math.max(1, ...bars);
  const nowBar = Math.min(sp.n - 1, Math.floor((view.now_ms - from) / sp.size));
  const ticks = [0, Math.round(sp.n / 3), Math.round((2 * sp.n) / 3), sp.n - 1].map((i) => (span === "today" ? hm(from + i * sp.size) : day(from + i * sp.size)));

  // History, a page at a time (newest first). `stack` holds the cursor of each page shown so far.
  const [stack, setStack] = useState<(number | null)[]>([null]);
  const local = (limit: number, before: number | null) => Promise.resolve(view.history.filter((r) => before === null || r.at_ms < before).slice(0, limit));
  const first = useMemo(() => rows.slice(0, PAGE_SIZE + 1), [rows]);
  const [page, setPage] = useState<Recent[]>(first);
  const cursor = stack[stack.length - 1];
  useEffect(() => setStack([null]), [agent, model, span]);
  useEffect(() => {
    let live = true;
    if (cursor === null) setPage(first);
    pageOf(act.usage ?? local, cursor, keep, from, PAGE_SIZE).then((p) => live && setPage(p), () => {});
    return () => void (live = false);
  }, [cursor, first]);
  const shown = page.slice(0, PAGE_SIZE);
  const index = rows.findIndex((r) => r.id === shown[0]?.id);
  const startN = index >= 0 ? index + 1 : (stack.length - 1) * PAGE_SIZE + 1;

  return (
    <div class="px-page">
      <div class="px-filters">
        <div class="px-field"><label>Agent</label><Select value={agent} options={agents} all="All agents" onChange={setAgent} /></div>
        <div class="px-field"><label>Model</label><Select value={model} options={models} all="All models" onChange={setModel} /></div>
        <div class="px-field"><label>Time</label><div class="px-seg">{(Object.keys(SPANS) as Span[]).map((s) => <button type="button" aria-pressed={span === s} onClick={() => setSpan(s)}>{SPANS[s].name}</button>)}</div></div>
      </div>
      <div class="px-stats4">
        <div class="px-card"><span>Requests</span><b>{rows.length.toLocaleString()}</b><small>{failed ? `${failed.toLocaleString()} failed` : "None failed"}</small></div>
        <div class="px-card"><span>Tokens</span><b>{tokens(tin + tout)}</b><small>{tokens(tin)} in · {tokens(tout)} out</small></div>
        <div class="px-card"><span>Verified</span><b>{pct === null ? "—" : `${pct}%`}</b><small>{answered ? `${verified.toLocaleString()} of ${answered.toLocaleString()} responses` : "No responses yet"}</small></div>
      </div>
      <Card title="Usage over time" act={<div class="px-seg"><button type="button" aria-pressed={metric === "tokens"} onClick={() => setMetric("tokens")}>Tokens</button><button type="button" aria-pressed={metric === "requests"} onClick={() => setMetric("requests")}>Requests</button></div>}>
        <div class="px-chart" role="img" aria-label={`${metric === "tokens" ? "Tokens" : "Requests"} ${sp.label}`}>
          {bars.map((b, i) => <i class={i === nowBar ? "hi" : ""} style={{ height: `${(b / max) * 100}%` }} title={`${span === "today" ? hm(from + i * sp.size) : `${day(from + i * sp.size)} ${hm(from + i * sp.size)}`} · ${metric === "tokens" ? `${tokens(b)} tokens` : `${b} requests`}`} />)}
        </div>
        <div class="px-axis">{ticks.map((t) => <span>{t}</span>)}</div>
      </Card>
      <div style={{ height: "16px" }} />
      <Card title="Usage history" desc={`${rows.length ? `${rows.length.toLocaleString()} records` : "No records"} · kept on this computer`} act={<button type="button" class="px-btn" onClick={() => act.exportUsage("csv")}><Icon.Download size={14} />Export CSV</button>}>
        {shown.length ? (
          <table class="px-table">
            <thead><tr><th>Time</th><th>Agent</th><th>Model</th><th class="r">Tokens</th><th>Result</th><th>Receipt ID</th></tr></thead>
            <tbody>
              {shown.map((r) => (
                <tr class="px-tr" tabIndex={0} onClick={() => act.openReceipt(r.id)} onKeyDown={(e) => e.key === "Enter" && act.openReceipt(r.id)}>
                  <td>{hm(r.at_ms)}<small>{day(r.at_ms)}</small></td>
                  <td>{agentName(r.agent)}</td>
                  <td class="px-mono px-model" style={{ fontSize: "12px" }} title={r.model}><span class="px-clamp">{soft(r.model)}</span></td>
                  <td class="r">{r.tokens.toLocaleString()}</td>
                  <td><State tone={RESULT[r.result][0]} text={RESULT[r.result][1]} /></td>
                  <td>
                    {r.receipt_id ? (
                      <button type="button" class="px-icon px-icon--ghost" aria-label="Copy receipt ID" title={r.receipt_id} onClick={(e) => { e.stopPropagation(); act.copy(r.receipt_id!, "Receipt ID"); }} onKeyDown={(e) => e.stopPropagation()}><Icon.Copy size={14} /></button>
                    ) : <span class="px-faint">—</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div class="px-empty">No requests in this time range.</div>
        )}
        {shown.length > 0 && (
          <div class="px-pager">
            {startN.toLocaleString()}–{(startN + shown.length - 1).toLocaleString()} of {rows.length.toLocaleString()}
            <button type="button" class="px-icon" aria-label="Previous page" disabled={stack.length < 2} onClick={() => setStack(stack.slice(0, -1))}><Icon.ChevronLeft size={14} /></button>
            <button type="button" class="px-icon" aria-label="Next page" disabled={page.length <= PAGE_SIZE} onClick={() => setStack([...stack, shown[shown.length - 1].at_ms])}><Icon.ChevronRight size={14} /></button>
          </div>
        )}
      </Card>
    </div>
  );
}

// ---- Settings page ----
function Item({ title, text, children, onClick }: { title: string; text?: string; children?: ComponentChildren; onClick?: () => void }) {
  return (
    <div class="px-item" role={onClick ? "button" : undefined} tabIndex={onClick ? 0 : undefined} onClick={onClick} onKeyDown={onClick && ((e) => e.key === "Enter" && onClick())}>
      <div class="px-item__text"><b>{title}</b>{text && <span>{text}</span>}</div>
      {children ?? <Icon.ChevronRight size={15} class="px-chev" />}
    </div>
  );
}
export function SettingsPage({ view, settings = SAMPLE_SETTINGS }: { view: View; settings?: SettingsView }) {
  const act = useActions();
  const s = settings;
  const appearance = (["system", "light", "dark"] as const).map((a) => (
    <button type="button" aria-pressed={s.appearance === a} onClick={() => act.setSetting({ appearance: a })}>{a[0].toUpperCase() + a.slice(1)}</button>
  ));
  return (
    <div class="px-page">
      <section class="px-section">
        <h2>General</h2>
        <div class="px-group">
          <Item title="Open at login" text="Opens the app in the menu bar when you log in."><Switch on={s.open_at_login} label="Open at login" onClick={() => act.setSetting({ open_at_login: !s.open_at_login })} /></Item>
          <Item title="Protect on launch" text="Turns protection on whenever the app starts."><Switch on={s.connect_on_launch} label="Protect on launch" onClick={() => act.setSetting({ connect_on_launch: !s.connect_on_launch })} /></Item>
          <Item title="Notifications" text="Tell me when protection stops or a response can't be verified."><Switch on={s.notifications} label="Notifications" onClick={() => act.setSetting({ notifications: !s.notifications })} /></Item>
          <Item title="Appearance"><div class="px-seg">{appearance}</div></Item>
        </div>
      </section>
      <section class="px-section">
        <h2>Connections</h2>
        <div class="px-group">
          <Item title="Account" text={view.account ? `API key ending ${view.account.key_last4} · ${view.phase === "protected" ? "Protected" : "Ready"}` : "Add your API key"} onClick={act.openKey} />
          <Item title="Local API" text={`${view.endpoint} · ${view.network_access ? "other devices allowed" : "this computer only"}`} onClick={act.openLocalApi} />
        </div>
      </section>
      <section class="px-section">
        <h2>Advanced</h2>
        <div class="px-group">
          <Item title="Export diagnostics" text="A report with no prompts, answers or keys, for support." onClick={() => act.exportUsage("json")} />
          <Item title="Reset settings" text="Turns protection off, disconnects agents and restores defaults. Keeps your key and usage." onClick={act.resetSettings} />
        </div>
      </section>
      <section class="px-section">
        <h2>About</h2>
        <div class="px-group">
          <Item title={`Trishool Proxy ${view.version}`}><button type="button" class="px-btn" onClick={act.checkUpdates}>Check for updates</button></Item>
          <Item title="Documentation" onClick={() => act.link(LINKS.docs)}><Icon.External size={15} /></Item>
        </div>
      </section>
    </div>
  );
}

// ---- Dialogs ----
export function Dialog({ title, sub, children, foot }: { title: string; sub?: string; children: ComponentChildren; foot?: ComponentChildren }) {
  const act = useActions();
  return (
    <div class="px-scrim" onClick={(e) => e.target === e.currentTarget && act.close()}>
      <div class="px-dialog" role="dialog" aria-modal="true" aria-label={title}>
        <h2>{title}</h2>
        {sub && <p>{sub}</p>}
        {children}
        {foot && <div class="px-dialog__foot">{foot}</div>}
      </div>
    </div>
  );
}

function CheckList({ checks }: { checks: Check[] }) {
  return (
    <ul class="px-checks">
      {checks.map((c) => (
        <li class={c.ok === false ? "bad" : c.ok === null ? "skip" : ""}>
          {c.ok === false ? <Icon.XCircle size={17} /> : c.ok === null ? <Icon.MinusCircle size={17} /> : <Icon.CheckCircle size={17} />}
          <b>{c.title}</b>
          <span>{c.detail}</span>
        </li>
      ))}
    </ul>
  );
}

function Facts({ rows }: { rows: [string, ComponentChildren][] }) {
  return (
    <dl class="px-facts">
      {rows.map(([k, v]) => (
        <>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </>
      ))}
    </dl>
  );
}

function Verdict({ ok, title, sub }: { ok: boolean; title: string; sub: string }) {
  return (
    <div class={`px-verdict ${ok ? "" : "px-verdict--bad"}`}>
      {ok ? <Icon.ShieldCheck size={26} /> : <Icon.ShieldAlert size={26} />}
      <div>
        <b>{title}</b>
        <span>{sub}</span>
      </div>
    </div>
  );
}

function Disclosure({ title, open, children }: { title: string; open?: boolean; children: ComponentChildren }) {
  const [on, setOn] = useState(!!open);
  return (
    <div class="px-disc">
      <div class="px-disc__head" role="button" tabIndex={0} aria-expanded={on} onClick={() => setOn(!on)} onKeyDown={(e) => e.key === "Enter" && setOn(!on)}>
        {on ? <Icon.ChevronDown size={15} /> : <Icon.ChevronRight size={15} />}
        {title}
      </div>
      {on && <div class="px-disc__body">{children}</div>}
    </div>
  );
}

const FINGERPRINT = /fingerprint|key|challenge/i;
const when = (ms: number) => `${day(ms)}, ${hm(ms)}`;

function verificationReport(v: VerificationView) {
  const lines = [`Trishool Proxy privacy verification: ${v.ok ? "Verified" : "Verification failed"}`, `Checked ${new Date(v.checked_at_ms).toISOString()}`];
  if (v.valid_until_ms) lines.push(`Valid until ${new Date(v.valid_until_ms).toISOString()}`);
  lines.push("", ...v.checks.map((c) => `[${c.ok === true ? "pass" : c.ok === false ? "FAIL" : "not run"}] ${c.title}: ${c.detail}`));
  if (v.details.length) lines.push("", ...v.details.map(([k, val]) => `${k}: ${val}`));
  return lines.join("\n");
}

/** The ⓘ on the protection card: did the gateway prove itself, in plain words, with the evidence one click away. */
export function VerificationDialog({ v, failed, details, retry_at_ms, now_ms }: { v?: VerificationView | null; failed?: boolean; details?: boolean; retry_at_ms?: number | null; now_ms?: number }) {
  const act = useActions();
  const data = v === undefined ? sampleVerification(failed) : v;
  const retry = retry_at_ms !== undefined ? (retry_at_ms !== null && now_ms !== undefined ? ` · retrying in ${Math.max(0, Math.ceil((retry_at_ms - now_ms) / 1000))} s` : "") : " · retrying in 30 s";
  return (
    <Dialog
      title="Privacy verification"
      foot={
        <>
          {data && <button type="button" class="px-btn" style={{ marginRight: "auto" }} onClick={() => act.copy(verificationReport(data), "Report")}><Icon.Copy size={14} />Copy report</button>}
          <button type="button" class="px-btn" onClick={act.verifyAgain}><Icon.Rotate size={14} />Verify again</button>
          <button type="button" class="px-btn px-btn--primary" onClick={act.close}>Done</button>
        </>
      }
    >
      {!data ? (
        <Verdict ok={false} title="Not checked yet" sub="Each request proves its box's hardware before anything is sent to it. With protection on, press Verify again to check one box now." />
      ) : data.ok ? (
        <Verdict ok title="Verified" sub={`Checked ${when(data.checked_at_ms)}${data.valid_until_ms ? ` · valid until ${hm(data.valid_until_ms)}` : ""} · checks again on its own`} />
      ) : (
        <Verdict ok={false} title="Verification failed" sub={`Checked ${when(data.checked_at_ms)} · nothing was sent${retry}`} />
      )}
      {data && <CheckList checks={data.checks} />}
      {data && data.details.length > 0 && (
        <Disclosure title="Technical details" open={details}>
          <Facts rows={data.details.map(([k, val]): [string, ComponentChildren] => [k, FINGERPRINT.test(k) ? <span class="px-mono">{val}</span> : val])} />
        </Disclosure>
      )}
    </Dialog>
  );
}

const RECEIPT_VERDICT: Record<string, [title: string, sub: string]> = {
  verified: ["Signed receipt verified", "This answer came from the verified hardware, unchanged."],
  failed: ["Receipt did not verify", "Treat this answer as unverified. The app has stopped using that hardware and checks again."],
  pending: ["Receipt still being checked", "The app is checking this answer's signed receipt."],
  none: ["No signed receipt", "This answer came without a receipt, so it can't be checked. Treat it as unverified."],
};

/** One request's receipt, opened from a usage row. */
export function ReceiptDialog({ r, failed }: { r?: ReceiptModel; failed?: boolean }) {
  const act = useActions();
  const data = r ?? sampleReceipt(failed);
  const errored = !!data.error_code;
  const [title, sub] = errored ? ["Request failed", `It didn't complete (${data.error_code}). Nothing was answered, so there's no receipt.`] : RECEIPT_VERDICT[data.receipt] ?? RECEIPT_VERDICT.none;
  const json = data.signed ? JSON.stringify(data.signed, null, 2) : null;
  return (
    <Dialog
      title="Request receipt"
      foot={
        <>
          {json && <button type="button" class="px-btn" style={{ marginRight: "auto" }} onClick={() => act.saveReceipt(data.id)}><Icon.Download size={14} />Save receipt</button>}
          <button type="button" class="px-btn px-btn--primary" onClick={act.close}>Done</button>
        </>
      }
    >
      <Verdict ok={data.ok} title={title} sub={sub} />
      <Facts
        rows={[
          ["Time", when(data.at_ms)],
          ["Agent", agentName(data.agent)],
          ["Model", <span class="px-mono">{data.model}</span>],
          ["Tokens", `${data.in.toLocaleString()} in · ${data.out.toLocaleString()} out`],
          ...(data.receipt_id
            ? [["Receipt ID", <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}><span class="px-mono px-select-text">{data.receipt_id}</span><button type="button" class="px-icon px-icon--ghost" aria-label="Copy receipt ID" onClick={() => act.copy(data.receipt_id!, "Receipt ID")}><Icon.Copy size={14} /></button></span>] as [string, ComponentChildren]]
            : []),
        ]}
      />
      {!errored && <CheckList checks={data.checks} />}
      {json && (
        <Disclosure title="Signed receipt" open={data.ok}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
            <span class="px-faint" style={{ fontSize: "12px" }}>Fingerprints and a signature only, never your prompt or the answer.</span>
            <button type="button" class="px-btn" onClick={() => act.copy(json, "Receipt")}><Icon.Copy size={14} />Copy</button>
          </div>
          <pre class="px-code px-select-text">{json}</pre>
        </Disclosure>
      )}
    </Dialog>
  );
}

function ProblemLine({ p }: { p: Problem | null }) {
  return p ? <p class="px-note px-note--bad" role="alert" style={{ margin: "10px 2px 0" }}>{p.plain} {p.action}</p> : null;
}

export function KeyDialog({ signedIn }: { signedIn?: boolean }) {
  const act = useActions();
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const save = async () => {
    setBusy(true);
    setProblem(null);
    const p = await act.saveKey(key);
    setBusy(false);
    if (p) setProblem(p);
    else setKey("");
  };
  const paste = async () => {
    try {
      setKey((await navigator.clipboard.readText()).trim());
    } catch {
      setProblem({ code: "paste_failed", plain: "The clipboard couldn't be read.", action: "Click the field and press ⌘V." });
    }
  };
  return (
    <Dialog
      title={signedIn ? "Your API key" : "Add your API key"}
      sub={signedIn ? "Paste a new key to replace the saved one, or remove it from this computer." : "Create a key in your Trishool dashboard under API keys, then paste it here."}
      foot={<>
        {signedIn && <button type="button" class="px-btn px-btn--danger" style={{ marginRight: "auto" }} onClick={act.signOut}>Remove key</button>}
        <button type="button" class="px-btn" onClick={act.close}>Cancel</button>
        <button type="button" class="px-btn px-btn--primary" disabled={busy || !key.trim()} onClick={save}>{busy ? "Checking…" : "Save and protect"}</button>
      </>}
    >
      <div class="px-input">
        <input type="password" autoComplete="off" spellcheck={false} placeholder="sk-tri-…" aria-label="API key" value={key} autoFocus
          onInput={(e) => setKey((e.target as HTMLInputElement).value)} onKeyDown={(e) => e.key === "Enter" && key.trim() && !busy && save()} />
        <button type="button" class="px-btn" onClick={paste}>Paste</button>
      </div>
      <ProblemLine p={problem} />
      <p class="px-note" style={{ margin: "10px 2px 0" }}>Saved in this computer's keychain. The app only ever shows its last 4 characters.</p>
      <div style={{ marginTop: "14px" }}><button type="button" class="px-btn" onClick={() => act.link(LINKS.keys)}>Get API key<Icon.External size={13} /></button></div>
    </Dialog>
  );
}

export function LocalApiDialog({ settings = SAMPLE_SETTINGS }: { settings?: SettingsView }) {
  const act = useActions();
  const [port, setPort] = useState(String(settings.port));
  const [allow, setAllow] = useState(settings.allow_network_access);
  const [hosts, setHosts] = useState(settings.client_hosts.join(", "));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [rotated, setRotated] = useState(false);
  const save = async () => {
    const n = Number(port);
    if (!Number.isInteger(n) || n < 1024 || n > 65535) {
      setProblem({ code: "bad_port", plain: "The port must be a whole number from 1024 to 65535.", action: "" });
      return;
    }
    setBusy(true);
    setProblem(null);
    const p = await act.saveLocalApi({ port: n, allow_network_access: allow, client_hosts: allow ? hosts.split(/[\s,]+/).filter(Boolean) : settings.client_hosts });
    setBusy(false);
    if (p) setProblem(p);
  };
  const rotate = async () => {
    const p = await act.rotateToken();
    setProblem(p);
    setRotated(!p);
  };
  return (
    <Dialog title="Local API settings" sub="Where your tools and agents connect on this computer." foot={<><button type="button" class="px-btn" onClick={act.close}>Cancel</button><button type="button" class="px-btn px-btn--primary" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save"}</button></>}>
      <div class="px-group">
        <Item title="Port" text="Agents reconnect on their own after a change.">
          <div class="px-input" style={{ width: "96px" }}>
            <input inputMode="numeric" aria-label="Port" value={port} onInput={(e) => setPort((e.target as HTMLInputElement).value.replace(/\D/g, "").slice(0, 5))} />
          </div>
        </Item>
        <Item title="API token" text={rotated ? "New token made. Connected agents got it too; other tools need the new one." : "Each agent also gets its own token when connected."}><button type="button" class="px-btn" onClick={rotate}><Icon.Rotate size={14} />Rotate</button></Item>
        <Item title="Allow other devices" text={allow ? "On: devices on your network that use an allowed host name can connect." : "Off: only this computer can connect."}><Switch on={allow} label="Allow other devices" onClick={() => setAllow(!allow)} /></Item>
        {allow && (
          <Item title="Allowed host names" text="The names other devices use to reach this computer, comma-separated (for Docker: host.docker.internal).">
            <div class="px-input" style={{ width: "200px" }}>
              <input aria-label="Allowed host names" spellcheck={false} placeholder="host.docker.internal" value={hosts} onInput={(e) => setHosts((e.target as HTMLInputElement).value)} />
            </div>
          </Item>
        )}
      </div>
      <ProblemLine p={problem} />
    </Dialog>
  );
}

/** A yes/no question before something that can't be undone from the window. */
export function ConfirmDialog({ title, sub, confirm, onConfirm }: { title: string; sub: string; confirm: string; onConfirm: () => void }) {
  const act = useActions();
  return (
    <Dialog title={title} sub={sub} foot={<><button type="button" class="px-btn" onClick={act.close}>Cancel</button><button type="button" class="px-btn px-btn--primary" onClick={onConfirm}>{confirm}</button></>}>
      <span />
    </Dialog>
  );
}
