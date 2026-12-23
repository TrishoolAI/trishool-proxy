//! `trishool-proxy`: the Trishool private AI proxy without a window (servers, Docker, scripts).
//!
//! Same core as the desktop app, same folders, same rules: loopback only unless network access
//! is allowed, a local token on every request, nothing sent unsealed. The API key is read from
//! a hidden prompt or stdin, never from an argument, and is never printed.

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use trishool_proxy_core::config::Paths;
use trishool_proxy_core::{Problem, Protection, Service, Snapshot};

/// How often a failed or offline proxy tries to prove the gateway again.
const RETRY_EVERY: Duration = Duration::from_secs(30);
/// Reseller mode retries sooner: a server waiting on its verifier or the gateway should be back
/// within seconds.
const RESELLER_RETRY_EVERY: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(
    name = "trishool-proxy",
    version,
    about = "Seal your AI requests so only verified secure hardware can read them."
)]
struct Cli {
    /// Print machine-readable JSON.
    #[arg(long, global = true)]
    json: bool,
    /// Keep config and data in this folder (Docker: /data). Default: the app's folders.
    #[arg(long, global = true, env = "TRISHOOL_PROXY_HOME")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the Local API and protection in the foreground until stopped.
    #[command(alias = "start")]
    Serve {
        /// Listen only; don't start protection.
        #[arg(long)]
        no_protect: bool,
        /// Reseller mode: the server profile run beside a reseller's own servers. The API key
        /// comes from TRISHOOL_API_KEY or TRISHOOL_API_KEY_FILE (or a saved owner-only file),
        /// never the keychain; nothing per request is written to disk; logs are JSON lines with
        /// ids and counts only. Every Local API guard stays on.
        #[arg(long, env = "TRISHOOL_RESELLER",
            value_parser = clap::builder::BoolishValueParser::new())]
        reseller: bool,
        /// Proof enforcement: `on` (default) or `off` (TESTING ONLY: every check still runs; a
        /// box that fails its proof is logged and sent to anyway, and the answer is marked
        /// `x-trishool-proof: not-enforced:<code>`). Anything but the exact word `off` is on.
        /// Wins over TRISHOOL_PROOF_ENFORCE.
        #[arg(long, value_name = "on|off")]
        proof_enforce: Option<String>,
    },
    /// Is protection on, and where do tools connect?
    Status,
    /// Save your Trishool API key (hidden prompt, or piped on stdin).
    Login {
        /// Read the key from stdin instead of prompting.
        #[arg(long)]
        stdin: bool,
    },
    /// Forget the saved API key.
    Logout,
    /// The local token tools use to call the Local API.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Models your key can use (only sealed ones work through the proxy).
    Models,
    /// What went through the proxy: counts only, never content.
    Usage {
        #[command(subcommand)]
        command: Option<UsageCmd>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// One request's signed receipt, as the box signed it (checked on the website, not here).
    /// ID is the proxy's request id (`req-…`) or the receipt id (`rcpt-…`).
    Receipt { id: String },
    /// Connect coding agents to the proxy.
    #[command(subcommand)]
    Agents(AgentsCmd),
    /// Check everything step by step, including which hardware was proven.
    Doctor {
        /// Prove a box for this model (default: the first sealed model).
        #[arg(long)]
        model: Option<String>,
    },
    /// Show or change settings.
    #[command(subcommand)]
    Settings(SettingsCmd),
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Masked unless --reveal.
    Show {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        reveal: bool,
    },
    /// Make a new token; the old one stops working. Connected agents are updated.
    Rotate {
        #[arg(long)]
        agent: Option<String>,
    },
}

#[derive(Subcommand)]
enum UsageCmd {
    /// Write the history to a file (csv or json).
    Export {
        path: Option<PathBuf>,
        #[arg(long, default_value = "csv")]
        format: String,
    },
    /// Delete the history on this computer.
    Clear {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AgentsCmd {
    List,
    /// Point an agent at the proxy (its own token).
    Connect {
        id: String,
        #[arg(long)]
        model: Option<String>,
        /// Show what would change; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Refuse if the agent's settings changed since this --dry-run revision.
        #[arg(long)]
        revision: Option<String>,
    },
    Disconnect {
        id: String,
    },
}

#[derive(Subcommand)]
enum SettingsCmd {
    Show,
    /// e.g. `settings set port 8788`, `settings set client_hosts '["proxy"]'`.
    Set {
        key: String,
        value: String,
    },
    /// Back to the defaults (keeps the key and tokens).
    Reset,
}

fn main() {
    let cli = Cli::parse();
    let verbose = matches!(cli.command, Command::Serve { .. });
    let reseller = matches!(cli.command, Command::Serve { reseller: true, .. });
    let filter = tracing_subscriber::EnvFilter::try_from_env("TRISHOOL_LOG").unwrap_or_else(|_| {
        if verbose {
            "info".into()
        } else {
            "warn".into()
        }
    });
    let logs = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter);
    if reseller {
        // One JSON object per line: ids, codes and counts, never content.
        logs.json()
            .flatten_event(true)
            .with_current_span(false)
            .init();
    } else {
        logs.with_ansi(std::io::stderr().is_terminal()).init();
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => fail(&format!("couldn't start: {e}")),
    };
    match runtime.block_on(run(cli)) {
        Ok(code) => std::process::exit(code),
        Err(e) => fail(&format!("{e:#}")),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1)
}

fn problem(p: &Problem) -> anyhow::Error {
    anyhow::anyhow!("{} {}", p.plain, p.action)
}

fn out(json_mode: bool, value: &Value, text: impl FnOnce()) {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(value).unwrap_or_default()
        );
    } else {
        text();
    }
}

async fn run(cli: Cli) -> anyhow::Result<i32> {
    let paths = match cli.home.clone() {
        Some(dir) => Paths::single(dir),
        None => Paths::default_for_app()?,
    };
    let reseller = matches!(cli.command, Command::Serve { reseller: true, .. });
    let enforce_flag = match &cli.command {
        Command::Serve { proof_enforce, .. } => proof_enforce.clone(),
        _ => None,
    };
    let svc = Service::open_with(paths, |s| {
        s.reseller |= reseller;
        if let Some(v) = &enforce_flag {
            s.proof_not_enforced = !trishool_proxy_core::config::proof_enforced(v);
        }
    })
    .context("couldn't open the proxy's folders")?;
    let j = cli.json;
    match cli.command {
        Command::Serve { no_protect, .. } if svc.settings().reseller => {
            serve_reseller(&svc, no_protect).await
        }
        Command::Serve { no_protect, .. } => serve(&svc, no_protect).await,
        Command::Status => status(&svc, j).await,
        Command::Login { stdin } => {
            let key = read_key(stdin)?;
            let snap = svc.sign_in(&key).await.map_err(|p| problem(&p))?;
            out(
                j,
                &json!({"signed_in": true, "key_hint": snap.key_hint}),
                || {
                    println!(
                        "Saved your API key ({}).",
                        snap.key_hint.as_deref().unwrap_or("")
                    );
                },
            );
            Ok(0)
        }
        Command::Logout => {
            svc.sign_out()?;
            out(j, &json!({"signed_in": false}), || {
                println!("Signed out. The key was removed.")
            });
            Ok(0)
        }
        Command::Token(TokenCmd::Show { agent, reveal }) => {
            let Some(token) = svc.reveal_token(agent.as_deref()) else {
                bail!("no token for that agent; connect it first");
            };
            let shown = if reveal {
                token
            } else {
                trishool_proxy_core::secrets::mask(&token)
            };
            out(j, &json!({"token": shown}), || println!("{shown}"));
            Ok(0)
        }
        Command::Token(TokenCmd::Rotate { agent }) => {
            let token = svc.rotate_token(agent.as_deref())?;
            let masked = trishool_proxy_core::secrets::mask(&token);
            out(j, &json!({"token": masked}), || {
                println!(
                    "New token {masked}. The old one no longer works. Show it with `token show --reveal`."
                );
            });
            Ok(0)
        }
        Command::Models => {
            let list = svc.models(true).await.map_err(|p| problem(&p))?;
            out(j, &json!(list), || {
                for m in &list {
                    println!(
                        "{}{}",
                        m.id,
                        if m.sealed {
                            ""
                        } else {
                            "  (not sealed: not available here)"
                        }
                    );
                }
            });
            Ok(0)
        }
        Command::Usage {
            command: None,
            limit,
        } => {
            let records = svc.usage(limit, None);
            out(j, &json!(records), || {
                if records.is_empty() {
                    println!("No requests yet.");
                }
                for r in &records {
                    println!(
                        "{}  {:<12} {:<28} {:>6} in {:>6} out  {:<8} receipt {}",
                        r.id,
                        r.agent,
                        r.model,
                        r.prompt_tokens,
                        r.completion_tokens,
                        r.status,
                        r.receipt_id.as_deref().unwrap_or("none")
                    );
                }
            });
            Ok(0)
        }
        Command::Usage {
            command: Some(UsageCmd::Export { path, format }),
            ..
        } => {
            if !matches!(format.as_str(), "csv" | "json") {
                bail!("--format is csv or json");
            }
            let path = path.unwrap_or_else(|| {
                Service::downloads_dir().join(format!("trishool-usage.{format}"))
            });
            svc.export_usage(&path, &format)?;
            out(j, &json!({"path": path}), || {
                println!("Wrote {}", path.display())
            });
            Ok(0)
        }
        Command::Usage {
            command: Some(UsageCmd::Clear { yes }),
            ..
        } => {
            if !yes {
                bail!("this deletes the usage history on this computer; add --yes to confirm");
            }
            svc.clear_usage()?;
            out(j, &json!({"cleared": true}), || {
                println!("Usage history deleted.")
            });
            Ok(0)
        }
        Command::Receipt { id } => {
            let Some(view) = svc.receipt(&id) else {
                bail!("no request with id {id}")
            };
            out(j, &json!(view), || {
                if let Some(trust) = &view.trust {
                    let tee = view.tee.unwrap_or(false);
                    println!("Box: {trust} · TEE: {}", if tee { "yes" } else { "no" });
                }
                println!(
                    "Not checked here: check it on the Trishool website, or read it yourself."
                );
                match &view.receipt {
                    Some(r) => {
                        println!("\n{}", serde_json::to_string_pretty(r).unwrap_or_default())
                    }
                    None => println!("\nThis request has no signed receipt."),
                }
            });
            Ok(0)
        }
        Command::Agents(cmd) => agents(&svc, cmd, j).await,
        Command::Doctor { model } => doctor(&svc, j, model.as_deref()).await,
        Command::Settings(cmd) => settings(&svc, cmd, j).await,
    }
}

fn read_key(from_stdin: bool) -> anyhow::Result<String> {
    if from_stdin || !std::io::stdin().is_terminal() {
        let mut key = String::new();
        std::io::stdin().read_to_string(&mut key)?;
        return Ok(key.trim().to_owned());
    }
    eprint!("Trishool API key (hidden): ");
    std::io::stderr().flush()?;
    Ok(rpassword::read_password()?.trim().to_owned())
}

fn describe(snap: &Snapshot) -> String {
    match snap.protection {
        Protection::Protected => "Protected: requests are sealed to verified hardware.".into(),
        Protection::Starting => "Verifying…".into(),
        Protection::Off => "Not protected: protection is off.".into(),
        Protection::Failed | Protection::Offline => match &snap.problem {
            Some(p) => format!("Not protected: {} {}", p.plain, p.action),
            None => "Not protected.".into(),
        },
    }
}

const ENFORCEMENT_OFF_BANNER: &str = "\n\
##############################################################\n\
#  PROOF ENFORCEMENT OFF: TESTING ONLY                       #\n\
#  Boxes that FAIL their proof are still sent your prompts.  #\n\
#  Never run this way with real data.                        #\n\
##############################################################\n";

async fn serve(svc: &Service, no_protect: bool) -> anyhow::Result<i32> {
    if svc.settings().proof_not_enforced {
        eprintln!("{ENFORCEMENT_OFF_BANNER}");
    }
    let addr = svc.serve().await.map_err(|p| problem(&p))?;
    eprintln!("Local API: http://{addr}/v1  (token: `trishool-proxy token show --reveal`)");
    if !no_protect {
        if !svc.snapshot().signed_in {
            eprintln!(
                "No API key yet: run `trishool-proxy login`. Requests are refused until then."
            );
        } else {
            eprintln!("{}", describe(&svc.start().await));
        }
    }
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            () = tokio::time::sleep(RETRY_EVERY) => {
                let snap = svc.snapshot();
                // Nothing is sent while failed or offline; keep trying to prove the gateway.
                if !no_protect && snap.signed_in && matches!(snap.protection, Protection::Failed | Protection::Offline) {
                    let again = svc.start().await;
                    if again.protection == Protection::Protected {
                        eprintln!("{}", describe(&again));
                    }
                }
            }
        }
    }
    eprintln!("Stopping.");
    svc.stop();
    svc.stop_serving();
    Ok(0)
}

/// `serve --reseller`: as `serve`, with every message a JSON log line, and no start without an
/// API key (there is no one to type `login` on a server).
async fn serve_reseller(svc: &Service, no_protect: bool) -> anyhow::Result<i32> {
    if !svc.snapshot().signed_in {
        bail!(
            "reseller mode needs an API key: set TRISHOOL_API_KEY, or TRISHOOL_API_KEY_FILE to an owner-only file"
        );
    }
    let addr = svc.serve().await.map_err(|p| problem(&p))?;
    let s = svc.settings();
    if s.proof_not_enforced {
        tracing::warn!(
            enforce = false,
            "PROOF ENFORCEMENT OFF: TESTING ONLY. Boxes that FAIL their proof are still sent prompts."
        );
    }
    tracing::info!(%addr, gateway = %s.gateway_url, box_trust = %s.box_trust, enforce = !s.proof_not_enforced,
        compose_pinned = !s.release.compose_hashes.is_empty(),
        os_image_pinned = !s.release.os_image_hash.is_empty(),
        "reseller mode: local API listening");
    if s.allow_network_access && s.client_hosts.is_empty() {
        tracing::warn!(
            "TRISHOOL_CLIENT_HOSTS is empty: only Host 127.0.0.1, localhost or [::1] is accepted; list the names or IPs your servers use"
        );
    }
    let report = |snap: &Snapshot| match &snap.problem {
        None => tracing::info!(protection = ?snap.protection, "protection"),
        Some(p) => tracing::warn!(protection = ?snap.protection, code = %p.code, "protection"),
    };
    if !no_protect {
        report(&svc.start().await);
    }
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            () = tokio::time::sleep(RESELLER_RETRY_EVERY) => {
                let snap = svc.snapshot();
                if !no_protect && matches!(snap.protection, Protection::Failed | Protection::Offline) {
                    report(&svc.start().await);
                }
            }
        }
    }
    let session = svc.snapshot().session;
    tracing::info!(
        requests = session.requests,
        errors = session.errors,
        "stopping"
    );
    svc.stop();
    svc.stop_serving();
    Ok(0)
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(s) => s,
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// What a running proxy says about itself (no token needed for /health).
async fn running(port: u16) -> Option<Value> {
    let client = reqwest_lite();
    let health: Value = client
        .get(format!("http://127.0.0.1:{port}/health"))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    // Something else may hold the port: only a Trishool proxy's own health answer counts.
    (health.get("protection").is_some() && health.get("version").is_some()).then_some(health)
}

fn reqwest_lite() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap_or_default()
}

async fn status(svc: &Service, j: bool) -> anyhow::Result<i32> {
    let snap = svc.snapshot();
    let live = running(snap.local_api.port).await;
    let protected = live
        .as_ref()
        .and_then(|h| h.get("protected"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let value = json!({
        "running": live.is_some(),
        "protected": protected,
        "protection": live.as_ref().and_then(|h| h.get("protection")).cloned().unwrap_or(json!("off")),
        "endpoint": format!("{}/v1", snap.local_api.url),
        "token": snap.token_hint,
        "signed_in": snap.signed_in,
        "key_hint": snap.key_hint,
        "release_configured": snap.release_configured,
        "session": snap.session,
    });
    out(j, &value, || {
        match &live {
            None => println!("Not running. Start it with `trishool-proxy serve`."),
            Some(_) if protected => {
                println!("Protected: requests are sealed to verified hardware.")
            }
            Some(_) => println!(
                "Running, not protected: requests are refused. `trishool-proxy doctor` says why."
            ),
        }
        println!("Endpoint   {}/v1", snap.local_api.url);
        println!("Token      {}", snap.token_hint);
        println!(
            "API key    {}",
            snap.key_hint
                .as_deref()
                .unwrap_or("not set (`trishool-proxy login`)")
        );
    });
    Ok(if protected { 0 } else { 2 })
}

async fn agents(svc: &Service, cmd: AgentsCmd, j: bool) -> anyhow::Result<i32> {
    match cmd {
        AgentsCmd::List => {
            let list = svc.agents();
            out(j, &json!(list), || {
                for a in &list {
                    let state = if a.connected {
                        "connected"
                    } else if a.installed {
                        "found"
                    } else {
                        "not installed"
                    };
                    println!("{:<14} {:<22} {state}", a.id, a.name);
                }
            });
        }
        AgentsCmd::Connect {
            id,
            model,
            dry_run,
            revision,
        } => {
            let model = match model {
                Some(m) => m,
                None => svc
                    .default_model()
                    .await
                    .context("no sealed model found; pass --model")?,
            };
            let plan = svc.plan_agent(&id, &model)?;
            if dry_run {
                out(j, &json!(plan), || {
                    println!("Would change {}:", plan.config_path);
                    for c in &plan.changes {
                        println!("  • {c}");
                    }
                    println!(
                        "Apply with: trishool-proxy agents connect {id} --model {model} --revision {}",
                        plan.revision
                    );
                });
                return Ok(0);
            }
            if revision.as_ref().is_some_and(|r| *r != plan.revision) {
                bail!(
                    "{} changed since the dry run; run --dry-run again",
                    plan.config_path
                );
            }
            svc.connect_agent(&id, &model, revision.as_deref().unwrap_or(&plan.revision))?;
            out(
                j,
                &json!({"connected": id, "model": model, "config_path": plan.config_path}),
                || {
                    println!("Connected {id} ({model}). Changed {}.", plan.config_path);
                },
            );
        }
        AgentsCmd::Disconnect { id } => {
            svc.disconnect_agent(&id)?;
            out(j, &json!({"disconnected": id}), || {
                println!("Disconnected {id}; its token no longer works.")
            });
        }
    }
    Ok(0)
}

async fn doctor(svc: &Service, j: bool, model: Option<&str>) -> anyhow::Result<i32> {
    let mut steps: Vec<Value> = vec![];
    let mut step = |name: &str, ok: bool, detail: String| {
        if !j {
            println!("{} {name}: {detail}", if ok { "✓" } else { "✗" });
        }
        steps.push(json!({"step": name, "ok": ok, "detail": detail}));
        ok
    };
    let snap = svc.snapshot();
    let settings = svc.settings();
    let mut good = step(
        "API key",
        snap.signed_in,
        snap.key_hint
            .clone()
            .unwrap_or_else(|| "not set: run `trishool-proxy login`".into()),
    );
    good &= step(
        "Approved release",
        snap.release_configured,
        if snap.release_configured {
            "set".into()
        } else {
            "not set (TRISHOOL_ADMISSION_* or settings)".into()
        },
    );
    let models = svc.models(true).await;
    good &= step(
        "Gateway",
        models.is_ok(),
        match &models {
            Ok(list) => format!(
                "{} answers; {} sealed models",
                settings.gateway_url,
                list.iter().filter(|m| m.sealed).count()
            ),
            Err(p) => format!("{} {}", p.plain, p.action),
        },
    );
    let mut boxes = json!([]);
    if good {
        let proved = svc.start().await;
        let on = proved.protection == Protection::Protected;
        good &= step("Protection", on, describe(&proved));
        // A pass means one real box was proven for a sealed model, as a request would prove it.
        let probe = if on {
            Some(svc.probe_model(model).await)
        } else {
            None
        };
        if let Some(probe) = &probe {
            good &= step(
                "Proof",
                probe.is_ok(),
                match probe {
                    Ok(v) => format!("a box was proven: {}", v.summary),
                    Err(p) => format!("no box could be proven: {} {}", p.plain, p.action),
                },
            );
        }
        if let Some(v) = svc.verification() {
            for c in &v.checks {
                if !j {
                    let mark = match c.ok {
                        Some(true) => "  ✓",
                        Some(false) => "  ✗",
                        None => "  –",
                    };
                    println!("{mark} {}: {}", c.title, c.detail);
                }
            }
        }
        // Diagnostics only: the boxes this run proved. The window never shows these.
        let proven = svc.snapshot().boxes;
        boxes = json!(proven);
        if !j {
            for b in &proven {
                println!(
                    "  {} {} · {} · card valid until {}",
                    b.short,
                    b.model,
                    b.trust_label,
                    b.card_expires_ms / 1000
                );
            }
        }
        svc.stop();
    }
    let live = running(snap.local_api.port).await;
    step(
        "Local API",
        true,
        match live {
            Some(_) => format!("running at {}/v1", snap.local_api.url),
            None => format!("not running (would listen at {}/v1)", snap.local_api.url),
        },
    );
    if j {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"ok": good, "steps": steps, "boxes": boxes}))?
        );
    }
    Ok(if good { 0 } else { 1 })
}

async fn settings(svc: &Service, cmd: SettingsCmd, j: bool) -> anyhow::Result<i32> {
    match cmd {
        SettingsCmd::Show => {
            let s = svc.settings();
            let v = serde_json::to_value(&s)?;
            if j {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if let Value::Object(map) = v {
                for (k, val) in map {
                    println!("{k:<22} {val}");
                }
            }
        }
        SettingsCmd::Set { key, value } => {
            let mut current = serde_json::to_value(svc.settings())?;
            let Some(slot) = current.get_mut(&key) else {
                bail!("no setting named {key}")
            };
            // JSON when it parses (numbers, booleans, lists), else plain text.
            *slot = serde_json::from_str(&value).unwrap_or(Value::String(value));
            let next = serde_json::from_value(current)
                .with_context(|| format!("{key} doesn't take that value"))?;
            svc.save_settings(next).await.map_err(|p| problem(&p))?;
            out(j, &json!({"saved": key}), || println!("Saved {key}."));
        }
        SettingsCmd::Reset => {
            svc.reset_settings().await.map_err(|p| problem(&p))?;
            out(j, &json!({"reset": true}), || {
                println!("Settings are back to the defaults.")
            });
        }
    }
    Ok(0)
}
