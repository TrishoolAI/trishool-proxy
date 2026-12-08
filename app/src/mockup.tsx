// The design mockup: every screen as a Mac-style window, dark and light side by side, drawn by the
// window's own pages (proxy/Pages.tsx) with sample data (view.ts). Built to one file by `npm run mockup`.
import type { ComponentChildren } from "preact";
import { render } from "preact";
import "./styles/tokens.css";
import "./styles/proxy.css";
import * as Icon from "./icons";
import { sample, type View } from "./view";
import {
  AgentsPage, KeyDialog, LocalApiDialog, OverviewPage, ProtectionOnly, ReceiptDialog, SettingsPage, VerificationDialog, Shell, UsagePage, type Page,
} from "./proxy/Pages";

document.documentElement.dataset.theme = "dark";
type T = "dark" | "light";

function Win({ theme, children, h = 860, w, bare, desk }: { theme: T; children: ComponentChildren; h?: number; w?: number; bare?: boolean; desk?: boolean }) {
  return (
    <figure class={`mwin${bare ? " mwin--bare" : ""}`} data-theme={theme} style={{ height: bare ? "auto" : `${h}px`, ...(w ? { width: `${w}px` } : {}) }}>
      {!bare && !desk && (
        <span class="lights" aria-hidden="true">
          <i style="background:#FF5F57" />
          <i style="background:#FEBC2E" />
          <i style="background:#28C840" />
        </span>
      )}
      {children}
    </figure>
  );
}

function Pair({ title, note, r, h, w, bare, desk }: { title: string; note: string; r: (t: T) => ComponentChildren; h?: number; w?: number; bare?: boolean; desk?: boolean }) {
  return (
    <section class="mpair">
      <header>
        <h2>{title}</h2>
        <p>{note}</p>
      </header>
      <div class="mrow">
        {(["dark", "light"] as T[]).map((t) => (
          <div>
            <span class="mtag">{t === "dark" ? "Dark" : "Light"}</span>
            <Win theme={t} h={h} w={w} bare={bare} desk={desk}>{r(t)}</Win>
          </div>
        ))}
      </div>
    </section>
  );
}

const at = (view: View, page: Page, body: ComponentChildren, over?: ComponentChildren) => (
  <>
    <Shell view={view} page={page}>{body}</Shell>
    {over}
  </>
);

function States() {
  const phases = ["verifying", "off", "failed", "offline"] as const;
  return (
    <div class="mstates">
      {phases.map((p) => <ProtectionOnly view={sample(p)} />)}
    </div>
  );
}

function Tray({ view }: { view: View }) {
  const on = view.phase === "protected";
  return (
    <div class="tray">
      <div class="tray__bar">
        <b>Finder</b><span>File</span><span>Edit</span><span>View</span>
        <span class="tray__right">
          <span class="tray__icon"><Icon.Mark size={15} /><span class={`tray__dot ${on ? "on" : ""}`} /></span>
          <span>Mon 8 Dec 14:32</span>
        </span>
      </div>
      <ul class="tray__menu" role="menu">
        <li class="dis">{on ? "Protected · 01:47:02" : "Not protected"}</li>
        <li class="sep" />
        <li>{on ? "Stop Protection" : "Start Protection"}</li>
        <li>Copy Local API Endpoint</li>
        <li class="sep" />
        <li>Open Trishool Proxy</li>
        <li>Settings… <kbd>⌘,</kbd></li>
        <li class="sep" />
        <li>Quit Trishool Proxy <kbd>⌘Q</kbd></li>
      </ul>
    </div>
  );
}

function Mockup() {
  const on = sample("protected");
  const first = sample("off", { firstRun: true });
  return (
    <main class="mpage">
      <header class="mhead">
        <Icon.Mark size={34} />
        <div>
          <h1>Trishool Proxy · app mockup v2</h1>
          <p>
            Laid out like Phala's Private AI Proxy, with a Mac-style finish (floating sidebar, rounded icons, system font) in Trishool colours. Only what an end user needs: are my requests
            protected, where do my tools connect, which agents use it, what did I use. Sample data; times in IST.
          </p>
        </div>
      </header>

      <Pair title="1 · Overview, protected" note="Protection card (lit lime, with sealed bytes drifting behind it), session totals, Local API endpoint and token, agents with one switch each, recent usage. The ⓘ button explains what Protected means." r={() => at(on, "overview", <OverviewPage view={on} />)} />

      <Pair title="2 · First run" note="No key yet: the card offers Add API key…, and Get started takes the place of the session numbers. Paste the key; it goes to the keychain." r={() => at(first, "overview", <OverviewPage view={first} />, <KeyDialog />)} h={950} />

      <Pair title="3 · Protection states" note="Verifying (says what it's checking), Not protected, Verification failed (plain reason, retries on its own, Try again), Offline (requests are held, nothing is sent unprotected)." r={() => <States />} bare />

      <Pair title="4 · Privacy verification (the ⓘ on the protection card)" note="Did the gateway prove itself? A verdict, five plain checks, and the technical evidence one click away for anyone who wants it. Verify again or copy the report. No machine names or routing details." r={() => at(on, "overview", <OverviewPage view={on} />, <VerificationDialog details />)} h={900} />

      <Pair title="4b · Privacy verification, failed" note="Which check failed, in plain words; the later checks show as not run. Nothing is sent while it's failed; the app keeps retrying." r={() => at(sample("failed"), "overview", <OverviewPage view={sample("failed")} />, <VerificationDialog failed />)} h={860} />

      <Pair title="5 · Agents" note="Detected agents with a connect switch; agents not on this computer link to their website. Protection status and switch sit in the page header on every page but Overview." r={() => at(on, "agents", <AgentsPage view={on} />)} />

      <Pair title="6 · Usage" note="Filter by agent, model and time; totals; usage over time; the history table. Each row opens its receipt. Export CSV. Kept on this computer only: counts, never content." r={() => at(on, "usage", <UsagePage view={on} />)} h={1200} />

      <Pair title="7 · Request receipt" note="Click any usage row. The verdict, what the request was, four plain receipt checks, and the signed receipt itself (Copy or Save) so anyone can check it independently." r={() => at(on, "usage", <UsagePage view={on} />, <ReceiptDialog />)} h={940} />

      <Pair title="7b · Request receipt, failed" note="Says what didn't match and what that means for you. The app stops using that hardware and proves the gateway again." r={() => at(on, "usage", <UsagePage view={on} />, <ReceiptDialog failed />)} h={860} />

      <Pair title="8 · Settings" note="General, Connections, Advanced, About, as grouped rows. Account and Local API open small dialogs." r={() => at(on, "settings", <SettingsPage view={on} />)} h={1000} />

      <Pair title="9 · Local API settings" note="Port, token rotation, and whether other devices may connect (off by default)." r={() => at(on, "overview", <OverviewPage view={on} />, <LocalApiDialog />)} />

      <Pair title="11 · Smallest window (880 × 600): Overview" note="The page measures its own width: below 720 px of content the overview becomes one column and the window scrolls as one page. Nothing is hidden or cut: long model names and addresses wrap at / . - : and numbers never wrap." r={() => at(on, "overview", <OverviewPage view={on} />)} w={880} h={600} />

      <Pair title="12 · Smallest window (880 × 600): Usage" note="Filters go to two rows and the totals to two columns. The table keeps every column; model names wrap to two lines with the full name on hover." r={() => at(on, "usage", <UsagePage view={on} />)} w={880} h={600} />

      <Pair title="10 · Menu bar" note="The Ψ with a status dot. Start or stop protection, copy the endpoint, open the window, quit. Closing the window keeps protection running." r={(t) => <Tray view={t === "dark" ? on : sample("off")} />} h={330} desk />
    </main>
  );
}

render(<Mockup />, document.getElementById("root")!);
