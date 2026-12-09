//! Trishool Proxy's desktop app: the window, the menu-bar item, and one thin command per
//! `Service` method. Nothing here re-implements the core.
//!
//! ```text
//!   window (Preact) ──invoke──► command ──► Service (crates/core)
//!          ▲                                   │ subscribe()
//!          └──── "proxy://changed" ◄── watcher ◄┘ (also updates the menu-bar item)
//! ```
//!
//! Every failure reaches the window as a `Problem {code, plain, action}`. API keys, local
//! tokens, prompts and answers are never logged or emitted; a token only crosses to the window
//! when the user asks to see it (`reveal_token`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, State, Wry};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as _};
use tauri_plugin_clipboard_manager::ClipboardExt as _;
use tauri_plugin_opener::OpenerExt as _;
use trishool_proxy_core::config::Paths;
use trishool_proxy_core::service::{ReceiptView, Verification};
use trishool_proxy_core::{
    AgentInfo, AgentPlan, ModelInfo, Problem, Protection, Service, Settings, Snapshot, UsageRecord,
};

/// Something the window shows changed: re-read what you show.
const CHANGED: &str = "proxy://changed";
/// The menu-bar item asks the window to open a page ("settings").
const NAVIGATE: &str = "proxy://navigate";
/// A failed or offline proof is tried again after this long.
const RETRY_AFTER: Duration = Duration::from_secs(30);
/// The usage log keeps at most this many records in memory.
const USAGE_MAX: usize = 5000;

/// What the commands share.
struct App {
    /// `Err` when the service couldn't open its folders: every command then returns that.
    service: Result<Service, Problem>,
    /// The Local API couldn't start (port in use...): shown in the protection card.
    serve_problem: Mutex<Option<Problem>>,
    /// When the next automatic retry of a failed proof happens.
    retry_at_ms: Mutex<Option<u64>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn problem(code: &str, plain: impl Into<String>, action: impl Into<String>) -> Problem {
    Problem {
        code: code.into(),
        plain: plain.into(),
        action: action.into(),
    }
}

/// Turns a core error into a Problem. Core error texts name files and reasons, never secrets.
fn plain<E: std::fmt::Display>(
    code: &'static str,
    action: &'static str,
) -> impl FnOnce(E) -> Problem {
    move |e| problem(code, e.to_string(), action)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

impl App {
    fn svc(&self) -> Result<Service, Problem> {
        self.service.clone()
    }

    /// The snapshot as the window shows it: a Local API that couldn't start shows as the problem.
    fn shown(&self, mut snap: Snapshot) -> Snapshot {
        if snap.problem.is_none() && !snap.local_api.listening {
            snap.problem = lock(&self.serve_problem).clone();
        }
        snap
    }

    /// Starts the Local API if it isn't listening; remembers why it couldn't.
    async fn ensure_serving(&self, s: &Service) -> bool {
        if s.snapshot().local_api.listening {
            *lock(&self.serve_problem) = None;
            return true;
        }
        match s.serve().await {
            Ok(_) => {
                *lock(&self.serve_problem) = None;
                true
            }
            Err(p) => {
                *lock(&self.serve_problem) = Some(p);
                false
            }
        }
    }

    /// Serve if needed, then prove a box. Without a Local API there is nothing to protect.
    async fn protect(&self, s: &Service) -> Snapshot {
        if !self.ensure_serving(s).await {
            return self.shown(s.snapshot());
        }
        let snap = s.start().await;
        self.shown(snap)
    }
}

// ---------- what the window shows ----------

#[tauri::command]
fn snapshot(state: State<'_, App>) -> Result<Snapshot, Problem> {
    Ok(state.shown(state.svc()?.snapshot()))
}

#[tauri::command]
fn verification(state: State<'_, App>) -> Result<Option<Verification>, Problem> {
    Ok(state.svc()?.verification())
}

/// When the app next retries a failed proof on its own (ms since the epoch), if it will.
#[tauri::command]
fn next_retry(state: State<'_, App>) -> Option<u64> {
    *lock(&state.retry_at_ms)
}

// ---------- protection ----------

#[tauri::command]
async fn serve(state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    if !state.ensure_serving(&s).await {
        return Err(lock(&state.serve_problem).clone().unwrap_or_else(|| {
            problem(
                "serve_failed",
                "The Local API couldn't start.",
                "Try another port in Local API settings.",
            )
        }));
    }
    Ok(state.shown(s.snapshot()))
}

#[tauri::command]
fn stop_serving(state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    s.stop_serving();
    Ok(state.shown(s.snapshot()))
}

#[tauri::command]
async fn start(state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    Ok(state.protect(&s).await)
}

#[tauri::command]
async fn verify_again(state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    if !state.ensure_serving(&s).await {
        return Ok(state.shown(s.snapshot()));
    }
    let snap = s.verify_again().await;
    Ok(state.shown(snap))
}

#[tauri::command]
fn stop(state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    *lock(&state.retry_at_ms) = None;
    Ok(state.shown(s.stop()))
}

// ---------- account ----------

/// Saves the key once the gateway accepts it. The key is never logged or sent back.
#[tauri::command]
async fn sign_in(state: State<'_, App>, api_key: String) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    let snap = s.sign_in(&api_key).await?;
    drop(api_key);
    Ok(state.shown(snap))
}

#[tauri::command]
fn sign_out(state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    *lock(&state.retry_at_ms) = None;
    let snap = s.sign_out().map_err(plain(
        "sign_out_failed",
        "Unlock your keychain and try again.",
    ))?;
    Ok(state.shown(snap))
}

/// The whole local token, only when the user asks to see or copy it.
#[tauri::command]
fn reveal_token(state: State<'_, App>, agent: Option<String>) -> Result<Option<String>, Problem> {
    Ok(state.svc()?.reveal_token(agent.as_deref()))
}

/// Makes a new local token. The new token isn't returned: Show or Copy asks for it.
#[tauri::command]
fn rotate_token(state: State<'_, App>, agent: Option<String>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    s.rotate_token(agent.as_deref()).map_err(plain(
        "rotate_failed",
        "Unlock your keychain and try again.",
    ))?;
    Ok(state.shown(s.snapshot()))
}

// ---------- settings ----------

#[tauri::command]
fn settings(state: State<'_, App>) -> Result<Settings, Problem> {
    Ok(state.svc()?.settings())
}

fn set_open_at_login(app: &AppHandle, on: bool) -> Result<(), Problem> {
    let launcher = app.autolaunch();
    let r = if on {
        launcher.enable()
    } else {
        launcher.disable()
    };
    r.map_err(plain(
        "login_item_failed",
        "Your settings were saved; try the switch again.",
    ))
}

#[tauri::command]
async fn save_settings(
    app: AppHandle,
    state: State<'_, App>,
    settings: Settings,
) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    let login_changed = s.settings().open_at_login != settings.open_at_login;
    let open_at_login = settings.open_at_login;
    let saved = s.save_settings(settings).await;
    // A Local API that wasn't running (port was in use) gets another go on the new settings.
    let serving = state.ensure_serving(&s).await;
    let snap = saved?;
    if login_changed {
        set_open_at_login(&app, open_at_login)?;
    }
    if !serving && let Some(p) = lock(&state.serve_problem).clone() {
        return Err(p);
    }
    Ok(state.shown(snap))
}

#[tauri::command]
async fn reset_settings(app: AppHandle, state: State<'_, App>) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    *lock(&state.retry_at_ms) = None;
    let snap = s.reset_settings().await;
    state.ensure_serving(&s).await;
    let snap = snap?;
    // Defaults don't open at login; a failure here doesn't undo the reset.
    let _ = set_open_at_login(&app, false);
    Ok(state.shown(snap))
}

// ---------- models, usage, receipts ----------

#[tauri::command]
async fn models(state: State<'_, App>, refresh: bool) -> Result<Vec<ModelInfo>, Problem> {
    state.svc()?.models(refresh).await
}

/// Newest first; `before_ms` pages back.
#[tauri::command]
fn usage(
    state: State<'_, App>,
    limit: usize,
    before_ms: Option<u64>,
) -> Result<Vec<UsageRecord>, Problem> {
    Ok(state.svc()?.usage(limit.min(USAGE_MAX), before_ms))
}

#[tauri::command]
fn receipt(state: State<'_, App>, id: String) -> Result<Option<ReceiptView>, Problem> {
    Ok(state.svc()?.receipt(&id))
}

/// Saves one request's signed receipt (fingerprints and a signature, never content) to Downloads.
#[tauri::command]
fn save_receipt(state: State<'_, App>, id: String) -> Result<String, Problem> {
    let s = state.svc()?;
    let receipt = s.receipt(&id).and_then(|r| r.receipt).ok_or_else(|| {
        problem(
            "no_receipt",
            "This request has no signed receipt to save.",
            "Pick a request marked Protected.",
        )
    })?;
    let dir = Service::downloads_dir();
    let stem = format!(
        "trishool-proxy-receipt-{}",
        id.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>()
    );
    let mut path = dir.join(format!("{stem}.json"));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem} {n}.json"));
        n += 1;
    }
    let body = serde_json::to_vec_pretty(&receipt).map_err(plain("save_failed", "Try again."))?;
    std::fs::write(&path, body).map_err(plain(
        "save_failed",
        "Check your Downloads folder is writable and try again.",
    ))?;
    Ok(path.display().to_string())
}

/// Writes the usage log to `path`, which must be a new file directly in Downloads.
#[tauri::command]
fn export_usage(state: State<'_, App>, path: String, format: String) -> Result<String, Problem> {
    let s = state.svc()?;
    if format != "csv" && format != "json" {
        return Err(problem(
            "bad_format",
            "Exports are CSV or JSON.",
            "Choose CSV or JSON.",
        ));
    }
    let path = PathBuf::from(path);
    if path.parent() != Some(Service::downloads_dir().as_path()) {
        return Err(problem(
            "bad_export_path",
            "Exports go to your Downloads folder.",
            "Export again from the app.",
        ));
    }
    s.export_usage(&path, &format).map_err(plain(
        "export_failed",
        "Check your Downloads folder is writable and try again.",
    ))?;
    Ok(path.display().to_string())
}

#[tauri::command]
fn clear_usage(state: State<'_, App>) -> Result<(), Problem> {
    state.svc()?.clear_usage().map_err(plain(
        "clear_failed",
        "Try again. If it keeps happening, restart the app.",
    ))
}

// ---------- agents ----------

#[tauri::command]
fn agents(state: State<'_, App>) -> Result<Vec<AgentInfo>, Problem> {
    Ok(state.svc()?.agents())
}

#[tauri::command]
async fn default_model(state: State<'_, App>) -> Result<Option<String>, Problem> {
    Ok(state.svc()?.default_model().await)
}

#[tauri::command]
fn plan_agent(state: State<'_, App>, id: String, model: String) -> Result<AgentPlan, Problem> {
    state.svc()?.plan_agent(&id, &model).map_err(plain(
        "agent_plan_failed",
        "Check the agent's settings file can be read, then try again.",
    ))
}

/// `revision` must match the plan; a file changed since then is refused with `agent_file_changed`.
#[tauri::command]
fn connect_agent(
    state: State<'_, App>,
    id: String,
    model: String,
    revision: String,
) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    let snap = s.connect_agent(&id, &model, &revision).map_err(|e| {
        let text = e.to_string();
        let code = if text.contains("changed since the plan") {
            "agent_file_changed"
        } else {
            "agent_connect_failed"
        };
        problem(
            code,
            text,
            "Check the agent's settings file, then try again.",
        )
    })?;
    Ok(state.shown(snap))
}

#[tauri::command]
fn disconnect_agent(state: State<'_, App>, id: String) -> Result<Snapshot, Problem> {
    let s = state.svc()?;
    let snap = s.disconnect_agent(&id).map_err(plain(
        "agent_disconnect_failed",
        "Check the agent's settings file, then try again.",
    ))?;
    Ok(state.shown(snap))
}

// ---------- files and links ----------

#[tauri::command]
fn downloads_dir() -> String {
    Service::downloads_dir().display().to_string()
}

/// A new dated file in Downloads, e.g. `trishool-proxy-usage-2026-12-08.csv` (then ` 2`, ` 3`...).
#[tauri::command]
fn export_path(format: String) -> Result<String, Problem> {
    if format != "csv" && format != "json" {
        return Err(problem(
            "bad_format",
            "Exports are CSV or JSON.",
            "Choose CSV or JSON.",
        ));
    }
    Ok(dated_path(&Service::downloads_dir(), &format, now_ms())
        .display()
        .to_string())
}

fn dated_path(dir: &Path, ext: &str, at_ms: u64) -> PathBuf {
    let (y, m, d) = civil_date(at_ms / 86_400_000);
    let stem = format!("trishool-proxy-usage-{y:04}-{m:02}-{d:02}");
    let mut path = dir.join(format!("{stem}.{ext}"));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem} {n}.{ext}"));
        n += 1;
    }
    path
}

/// Days since 1970-01-01 → (year, month, day), UTC (Howard Hinnant's algorithm).
fn civil_date(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Only Trishool's own pages: https://trishool.ai/… and https://<sub>.trishool.ai/….
fn allowed_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..end];
    if host.is_empty()
        || host.contains(['@', ':', '\\'])
        || host
            .chars()
            .any(|c| c.is_ascii_uppercase() || c.is_whitespace())
    {
        return false;
    }
    host == "trishool.ai"
        || host.strip_suffix(".trishool.ai").is_some_and(|sub| {
            !sub.is_empty() && !sub.starts_with('.') && !sub.ends_with('.') && !sub.contains("..")
        })
}

#[tauri::command]
fn open_url(app: AppHandle, url: String) -> Result<(), Problem> {
    if !allowed_url(&url) {
        return Err(problem(
            "link_not_allowed",
            "The app only opens trishool.ai pages.",
            "Open the link in your browser yourself.",
        ));
    }
    app.opener().open_url(url, None::<&str>).map_err(plain(
        "open_failed",
        "Open the page in your browser yourself.",
    ))
}

// ---------- watcher: events, menu-bar item, retries ----------

/// The menu-bar item's rows that change, and what the 1 s clock needs.
struct Tray {
    status: MenuItem<Wry>,
    toggle: MenuItem<Wry>,
    since_ms: Mutex<Option<u64>>,
}

fn elapsed(ms: u64) -> String {
    let s = ms / 1000;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

fn update_tray(app: &AppHandle, snap: &Snapshot) {
    let Some(tray) = app.try_state::<Tray>() else {
        return;
    };
    let on = snap.protection == Protection::Protected;
    *lock(&tray.since_ms) = if on { snap.protected_since_ms } else { None };
    let status = match snap.protection {
        Protection::Protected => format!(
            "Protected · {}",
            elapsed(now_ms().saturating_sub(snap.protected_since_ms.unwrap_or_else(now_ms)))
        ),
        Protection::Starting => "Verifying…".into(),
        Protection::Failed => "Not protected · verification failed".into(),
        Protection::Offline => "Not protected · offline".into(),
        Protection::Off => "Not protected".into(),
    };
    let _ = tray.status.set_text(status);
    // Failed and offline keep retrying on their own, so Stop is what the user can do there.
    let busy = snap.protection != Protection::Off;
    let _ = tray.toggle.set_text(if busy {
        "Stop Protection"
    } else {
        "Start Protection"
    });
}

/// A failed or offline proof is tried again after 30 s, unless protection was stopped meanwhile.
fn maybe_retry(app: &AppHandle, s: &Service, snap: &Snapshot) {
    let state = app.state::<App>();
    let failing =
        matches!(snap.protection, Protection::Failed | Protection::Offline) && snap.signed_in;
    let mut at = lock(&state.retry_at_ms);
    if !failing {
        if snap.protection != Protection::Starting {
            *at = None;
        }
        return;
    }
    if at.is_some() {
        return;
    }
    *at = Some(now_ms() + RETRY_AFTER.as_millis() as u64);
    drop(at);
    let (app, s) = (app.clone(), s.clone());
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(RETRY_AFTER).await;
        let state = app.state::<App>();
        let due = lock(&state.retry_at_ms).take().is_some();
        if due
            && matches!(
                s.inner().protection(),
                Protection::Failed | Protection::Offline
            )
        {
            state.protect(&s).await;
        }
    });
}

/// Turns each `subscribe()` tick into one "proxy://changed" event (no payload).
fn watch(app: AppHandle, s: Service) {
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut rx = s.subscribe();
        loop {
            let snap = s.snapshot();
            update_tray(&app, &snap);
            maybe_retry(&app, &s, &snap);
            if rx.changed().await.is_err() {
                break;
            }
            let _ = app.emit(CHANGED, ());
        }
    });
    // The menu-bar clock ("Protected · 01:47:02"), only while protected.
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let Some(tray) = app2.try_state::<Tray>() else {
                continue;
            };
            let since = *lock(&tray.since_ms);
            if let Some(since) = since {
                let _ = tray.status.set_text(format!(
                    "Protected · {}",
                    elapsed(now_ms().saturating_sub(since))
                ));
            }
        }
    });
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn toggle_protection(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<App>();
        let Ok(s) = state.svc() else {
            return show_main(&app);
        };
        let snap = s.snapshot();
        if snap.protection != Protection::Off {
            *lock(&state.retry_at_ms) = None;
            s.stop();
        } else if snap.signed_in {
            state.protect(&s).await;
        } else {
            // No key yet: the window's protection card offers "Add API key…".
            show_main(&app);
        }
    });
}

fn copy_endpoint(app: &AppHandle) {
    let Ok(s) = app.state::<App>().svc() else {
        return;
    };
    let _ = app.clipboard().write_text(s.snapshot().local_api.url);
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let status = MenuItem::with_id(app, "status", "Not protected", false, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Start Protection", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[
            &status,
            &PredefinedMenuItem::separator(app)?,
            &toggle,
            &MenuItem::with_id(app, "copy", "Copy Local API Endpoint", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "open", "Open Trishool Proxy", true, None::<&str>)?,
            &MenuItem::with_id(app, "settings", "Settings…", true, Some("CmdOrCtrl+,"))?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(
                app,
                "quit",
                "Quit Trishool Proxy",
                true,
                Some("CmdOrCtrl+Q"),
            )?,
        ],
    )?;
    let mut tray = TrayIconBuilder::with_id("trishool-proxy")
        .tooltip("Trishool Proxy")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "toggle" => toggle_protection(app),
            "copy" => copy_endpoint(app),
            "open" => show_main(app),
            "settings" => {
                show_main(app);
                let _ = app.emit(NAVIGATE, "settings");
            }
            "quit" => app.exit(0),
            _ => {}
        });
    // macOS: the Ψ as a template image, so the menu bar tints it. Elsewhere: the app icon.
    #[cfg(target_os = "macos")]
    {
        tray = tray
            .icon(tauri::image::Image::from_bytes(include_bytes!(
                "../icons/tray.png"
            ))?)
            .icon_as_template(true);
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    app.manage(Tray {
        status,
        toggle,
        since_ms: Mutex::new(None),
    });
    Ok(())
}

/// Opens the service, starts the Local API, and protects at once if the user asked for that.
fn boot(app: &AppHandle) {
    let service = Paths::default_for_app()
        .and_then(Service::open)
        .map_err(|e| {
            problem(
                "service_unavailable",
                format!("The proxy couldn't open its settings and data: {e}"),
                "Check your home folder is writable, then reopen the app.",
            )
        });
    if let Err(p) = &service {
        eprintln!("Trishool Proxy couldn't open its service: {}", p.plain);
    }
    app.manage(App {
        service: service.clone(),
        serve_problem: Mutex::new(None),
        retry_at_ms: Mutex::new(None),
    });
    let Ok(s) = service else { return };
    watch(app.clone(), s.clone());
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<App>();
        if !state.ensure_serving(&s).await {
            let _ = app.emit(CHANGED, ());
            return;
        }
        let snap = s.snapshot();
        if s.settings().connect_on_launch && snap.signed_in {
            state.protect(&s).await;
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let built = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .setup(|app| {
            boot(app.handle());
            build_tray(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // A menu-bar app: closing the window hides it; protection keeps running. Quit is in the menu.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && window.label() == "main"
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            snapshot,
            verification,
            next_retry,
            serve,
            stop_serving,
            start,
            verify_again,
            stop,
            sign_in,
            sign_out,
            reveal_token,
            rotate_token,
            settings,
            save_settings,
            reset_settings,
            models,
            usage,
            receipt,
            save_receipt,
            export_usage,
            clear_usage,
            agents,
            default_model,
            plan_agent,
            connect_agent,
            disconnect_agent,
            downloads_dir,
            export_path,
            open_url,
        ])
        .build(tauri::generate_context!());
    match built {
        Ok(app) => app.run(|app, event| {
            // macOS: clicking the Dock icon brings the hidden window back.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show_main(app);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app, event);
        }),
        Err(e) => {
            eprintln!("Trishool Proxy couldn't start: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_trishool_pages_open() {
        for ok in [
            "https://trishool.ai/",
            "https://trishool.ai",
            "https://docs.trishool.ai/proxy",
            "https://app.trishool.ai/keys?x=1",
        ] {
            assert!(allowed_url(ok), "{ok}");
        }
        for bad in [
            "http://trishool.ai/",
            "https://evil.ai/trishool.ai",
            "https://trishool.ai.evil.com/",
            "https://eviltrishool.ai/",
            "https://trishool.ai@evil.com/",
            "https://trishool.ai:8443/",
            "https://.trishool.ai/",
            "https://a..trishool.ai/",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://TRISHOOL.AI/",
        ] {
            assert!(!allowed_url(bad), "{bad}");
        }
    }

    #[test]
    fn export_files_are_dated_and_never_overwrite() {
        assert_eq!(civil_date(0), (1970, 1, 1));
        assert_eq!(civil_date(20_795), (2026, 12, 8));
        let dir = std::env::temp_dir().join(format!("tp-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = 20_795 * 86_400_000;
        let first = dated_path(&dir, "csv", at);
        assert_eq!(
            first.file_name().unwrap(),
            "trishool-proxy-usage-2026-12-08.csv"
        );
        std::fs::write(&first, "x").unwrap();
        assert_eq!(
            dated_path(&dir, "csv", at).file_name().unwrap(),
            "trishool-proxy-usage-2026-12-08 2.csv"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
