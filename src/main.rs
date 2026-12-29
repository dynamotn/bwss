//! bwss — a freedesktop Secret Service backed by a Bitwarden vault.

mod acl;
mod acl_confirm;
mod backend;
mod config;
mod core_ports;
mod daemon;
mod dbus;
mod fields;
mod fsutil;
mod hardening;
mod keyring;
mod logind;
mod migrate;
mod model;
#[cfg(test)]
mod perf;
mod prompter;
mod session;
mod sync;
#[cfg(all(test, feature = "vectors"))]
mod vectors;

use std::io::{BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use zbus::fdo::{DBusProxy, RequestNameFlags, RequestNameReply};
use zbus::names::BusName;
use zeroize::Zeroizing;

use dybw_core::api::{origin_of, resolve_server_urls};
use dybw_core::ports::Storage;
use dybw_core::profile;

use crate::backend::bitwarden::{ACCEPT_ROLLBACK, KDF_OFFERED, ROLLBACKS_HELD, kdf_offer, ran_kdf, rollbacks};
use crate::backend::{Backend, bitwarden::BitwardenBackend, kdf_text, memory::MemoryBackend};
use crate::config::{BackendKind, Credentials, Paths, Trust};
use crate::core_ports::storage::FileStorage;
use crate::daemon::Daemon;
use crate::dbus::{CONTROL_NAME, CONTROL_PATH};
use crate::keyring::Keyring;
use crate::prompter::{Confirm, Prompter};

const SECRETS_NAME: &str = "org.freedesktop.secrets";
const CONTROL_IFACE: &str = "io.github.dynamotn.bwss.Control1";

#[derive(Parser)]
#[command(version, about = "Secret Service (org.freedesktop.secrets) backed by Bitwarden")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the Secret Service on the session bus.
    Daemon {
        /// Take over org.freedesktop.secrets from another running provider.
        #[arg(long)]
        replace: bool,
    },
    /// Unlock the keyring: the daemon asks through its prompter, or the
    /// master password comes from stdin.
    Unlock {
        /// Read the password from the first line of stdin and send it to the
        /// daemon over the session bus. The check that the daemon is this
        /// same bwss binary is best effort; plain `bwss unlock` asks through
        /// the daemon's own pinentry and sends no password.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Lock the keyring and forget the keys.
    Lock,
    /// Pull changes from Bitwarden now.
    Sync {
        /// Take the server's versions of the items it sent older than the
        /// copy on this device (ADR 0019), for this one sync.
        #[arg(long)]
        accept_rollback: bool,
    },
    /// Show whether the keyring is unlocked.
    Status,
    /// Save the API key of the profile bwss serves, bound to its server.
    Login {
        #[arg(long)]
        client_id: String,
        /// Read the client secret from the first line of stdin instead of asking.
        #[arg(long)]
        client_secret_stdin: bool,
    },
    /// Turn per-application access control off or on, on this device.
    Acl {
        #[arg(value_enum)]
        mode: Switch,
    },
    /// Show or hide the item name, username and URI of marked items on this
    /// device, on the bus and in the locked index (ADR 0015).
    Derive {
        #[arg(value_enum)]
        mode: Switch,
    },
    /// Deprecated: use `bwss derive`.
    Index {
        #[command(subcommand)]
        command: IndexCommand,
    },
    /// Manage the configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Answer an unlock refused over the KDF (ADR 0017).
    Kdf {
        #[command(subcommand)]
        command: KdfCommand,
    },
    /// Answer an unlock refused over the account's security state (ADR 0019).
    Security {
        #[command(subcommand)]
        command: SecurityCommand,
    },
    /// Answer the question a queued change waits on, as `bwss status` lists
    /// it (ADR 0016), then sync. The daemon confirms `login` and `separate`
    /// in its own pinentry first.
    Answer {
        /// The item's id.
        id: String,
        #[arg(value_enum)]
        answer: AnswerArg,
    },
}

/// The answers to a history question.
#[derive(Clone, Copy, ValueEnum)]
enum AnswerArg {
    /// Write the app's value to the login password.
    Login,
    /// Keep the app's value in a hidden field of its own.
    Separate,
    /// Drop the change.
    Cancel,
}

impl AnswerArg {
    /// The answer as the daemon's `AnswerQueued` takes it.
    fn wire(self) -> &'static str {
        match self {
            AnswerArg::Login => "login",
            AnswerArg::Separate => "separate",
            AnswerArg::Cancel => "cancel",
        }
    }
}

#[derive(Subcommand)]
enum KdfCommand {
    /// Accept on this device the KDF the last unlock refused, after checking
    /// it in the web vault.
    Accept,
}

#[derive(Subcommand)]
enum SecurityCommand {
    /// Accept on this device a security state version lower than the one it
    /// saw: for a profile moved to another server or account.
    Accept { version: u64 },
}

#[derive(Clone, Copy, ValueEnum)]
enum Switch {
    Off,
    On,
}

#[derive(Subcommand)]
enum IndexCommand {
    /// Deprecated alias of `bwss derive on|off`.
    Derived {
        #[arg(value_enum)]
        mode: Switch,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Move ~/.config/bwss/config.toml into the shared dybw file.
    Migrate,
}

const ACL_OFF_QUESTION: &str = "Turn off per-application access control on this device?\n\
    Every program running as you could then use every keyring item without being asked.\n\
    Type \"yes\" to turn it off: ";

/// The question before derived attributes are turned on; `index` is the locked index.
fn derive_question(index: &std::path::Path) -> String {
    format!(
        "Turn derived attributes (bwss:name, bwss:username, bwss:uri) on for this device?\n\
         Every app on the session bus can then read the names, usernames and first URIs of marked items,\n\
         and they become guessable offline from ~/.cache: anyone who can read\n\
         {} can test guesses of them without the master password.\n\
         Type \"yes\" to turn it on: ",
        index.display()
    )
}

/// Asks `question` on the terminal; only "yes" confirms.
fn confirm(question: &str, tty: bool, input: &mut dyn BufRead, out: &mut dyn Write) -> anyhow::Result<bool> {
    if !tty {
        bail!("this needs a confirmation on a terminal, and stdin is not one");
    }
    write!(out, "{question}")?;
    out.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

/// `bwss kdf accept`: confirms on this device the KDF the last unlock
/// refused, or forgets a pin that cannot be read (ADR 0017). `origin` is the
/// identity origin of the configured server: an offer for another one is
/// never accepted.
async fn kdf_accept(
    storage: &impl Storage,
    origin: &str,
    ask: impl AsyncFnOnce(&str) -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let offer = kdf_offer(storage).await?.context("no unlock waits for a KDF confirmation on this device")?;
    if offer.origin != origin {
        bail!(
            "the KDF waiting for a confirmation came from {}, not from the configured server {origin}; \
             unlock again to be asked about this server",
            offer.origin
        );
    }
    match offer.kdf() {
        Some(kdf) => {
            let question = format!(
                "The server {origin} offers a weaker KDF than the one this device pinned: {}.\n\n\
                 Accept it only if you lowered it yourself in the web vault.",
                kdf_text(&kdf)
            );
            if !ask(&question).await? {
                bail!("not confirmed; the pinned KDF stays");
            }
            profile::accept_kdf(storage, kdf, origin).await?;
        }
        None => {
            if ran_kdf(storage).await.is_some() {
                bail!("the KDF pin saved on this device can be read; there is nothing to forget");
            }
            let question = format!(
                "The KDF pin saved on this device for {origin} is unreadable.\n\n\
                 Forget it? The next unlock pins the KDF the server offers."
            );
            if !ask(&question).await? {
                bail!("not confirmed; the pin stays");
            }
            storage.remove("kdf-pin").await?;
        }
    }
    Ok(storage.remove(KDF_OFFERED).await?)
}

/// `bwss security accept`: lets the security state version go down to
/// `version` on this device (ADR 0019).
async fn security_accept(
    storage: &impl Storage,
    version: u64,
    ask: impl AsyncFnOnce(&str) -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let question = format!(
        "Accept the account's security state version {version} on this device?\n\n\
         Do this only when the profile moved to another server or account: otherwise the server may be \
         serving old account keys."
    );
    if !ask(&question).await? {
        bail!("not confirmed; the version this device saw stays");
    }
    Ok(profile::accept_security_version(storage, version).await?)
}

/// `bwss sync --accept-rollback`: accepts, for the next sync of the unlocked
/// keyring, exactly the rollbacks held back now, which `bwss status` lists
/// (ADR 0019). Returns what it accepts, to show.
async fn accept_rollbacks(unlocked: bool, storage: &impl Storage) -> anyhow::Result<Vec<String>> {
    if !unlocked {
        bail!("the keyring is locked: unlock it, check what `bwss status` lists, then accept it; nothing was accepted");
    }
    let held = rollbacks(storage, ROLLBACKS_HELD).await;
    if held.is_empty() {
        bail!("no item is held back from an older server version; nothing to accept");
    }
    storage.save(ACCEPT_ROLLBACK, &serde_json::to_vec(&held)?).await?;
    Ok(held
        .iter()
        .map(|r| format!("accepting the server's version of {} (cipher {}, revision {})", r.id, r.cipher, r.revision))
        .collect())
}

/// The pinentry the daemon and the answering commands ask through, checked
/// right before every start (ADR 0008).
fn guarded_prompter(program: &str, trust: Trust) -> Prompter {
    let guard = Arc::new(trust);
    Prompter::guarded(program, Duration::from_secs(120), Arc::new(move |p: &str| verify_pinentry(&guard, p)))
}

/// The device state, the identity origin and the pinentry of the profile bwss serves.
fn answering() -> anyhow::Result<(FileStorage, String, Prompter)> {
    let paths = Paths::from_env();
    let trust = Trust::system()?;
    let config = config::load(&paths, &trust)?;
    let profile = config.profile.as_deref().context("bwss serves no profile")?;
    let origin = origin_of(&resolve_server_urls(&config.server_url)?.identity)?;
    Ok((FileStorage::new(&paths, profile), origin, guarded_prompter(&config.pinentry, trust)))
}

async fn pinentry_yes(prompter: &Prompter, question: &str) -> anyhow::Result<bool> {
    Ok(matches!(prompter.confirm(question, false).await?, Confirm::Once | Confirm::Always))
}

fn confirm_on_terminal(question: &str) -> anyhow::Result<bool> {
    confirm(question, std::io::stdin().is_terminal(), &mut std::io::stdin().lock(), &mut std::io::stderr())
}

fn read_line_secret(prompt: &str, from_stdin: bool) -> anyhow::Result<Zeroizing<String>> {
    if !from_stdin && std::io::stdin().is_terminal() {
        eprint!("{prompt}");
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line)?;
    let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
    if trimmed.is_empty() {
        bail!("no input");
    }
    Ok(trimmed)
}

async fn session_bus() -> anyhow::Result<zbus::Connection> {
    zbus::Connection::session().await.context("cannot reach the session bus")
}

async fn control() -> anyhow::Result<zbus::Proxy<'static>> {
    Ok(zbus::Proxy::new(&session_bus().await?, CONTROL_NAME, CONTROL_PATH, CONTROL_IFACE).await?)
}

/// The control interface of the connection that owns `CONTROL_NAME`, after
/// checking that it runs this same binary. The proxy talks to that unique
/// name, so the owner cannot change between the check and the call.
async fn verified_control() -> anyhow::Result<zbus::Proxy<'static>> {
    require_proc()?;
    let conn = session_bus().await?;
    let bus = DBusProxy::new(&conn).await?;
    let owner = bus
        .get_name_owner(BusName::try_from(CONTROL_NAME)?)
        .await
        .with_context(|| format!("{CONTROL_NAME} is not on the bus; is the bwss daemon running?"))?;
    let pid = bus.get_connection_unix_process_id(BusName::Unique(owner.as_ref())).await?;
    let me = std::env::current_exe().context("cannot find this executable")?;
    // A best-effort speed bump against processes of the same user. The
    // daemon is not dumpable, so its /proc/<pid>/exe is unreadable: the check
    // uses its user, command line and start time instead (TM-013).
    let my_uid = fsutil::User::current().context("cannot tell which user this is")?.uid;
    if let Err(why) = acl::check_daemon_owner(pid, &me, my_uid) {
        let who = acl::executable_of(pid).unwrap_or_else(|| acl::UNKNOWN.to_owned());
        bail!("refusing to send the password: {CONTROL_NAME} is owned by {who} (pid {pid}), {why}");
    }
    Ok(zbus::Proxy::new(&conn, owner.into_inner(), CONTROL_PATH, CONTROL_IFACE).await?)
}

/// The owner check reads `/proc/<pid>/{status,cmdline,stat}`, which only Linux has.
#[cfg(target_os = "linux")]
fn require_proc() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn require_proc() -> anyhow::Result<()> {
    bail!("--password-stdin needs Linux (/proc) to check who owns {CONTROL_NAME}; run `bwss unlock` without it")
}

/// "<executable> (pid N)" of whoever owns `name`, for error messages.
async fn owner_of(bus: &DBusProxy<'_>, name: &str) -> String {
    let Ok(name) = BusName::try_from(name) else { return acl::UNKNOWN.into() };
    let Ok(owner) = bus.get_name_owner(name).await else { return acl::UNKNOWN.into() };
    let pid = bus.get_connection_unix_process_id(BusName::Unique(owner.as_ref())).await.ok();
    let exe = pid.and_then(acl::executable_of);
    let who = pid.map_or(owner.to_string(), |pid| format!("pid {pid}"));
    format!("{} ({who})", exe.as_deref().unwrap_or(acl::UNKNOWN))
}

fn name_refusal(name: &str, owner: &str, replace: bool) -> String {
    if name == SECRETS_NAME {
        if replace {
            format!("{name} is owned by {owner}, which does not allow replacement")
        } else {
            format!("{name} is owned by {owner} (gnome-keyring, KWallet, KeePassXC?); use --replace")
        }
    } else {
        format!("{name} is owned by {owner}: another bwss, or a process squatting the name; stop it first")
    }
}

/// Takes `name` as its only owner, or says who holds it.
async fn claim(conn: &zbus::Connection, name: &'static str, replace: bool) -> anyhow::Result<()> {
    // No ALLOW_REPLACEMENT: nobody can take a name from bwss with REPLACE_EXISTING.
    let mut flags = RequestNameFlags::DO_NOT_QUEUE;
    if replace {
        flags |= RequestNameFlags::REPLACE_EXISTING;
    }
    let reply = match conn.request_name_with_flags(name, flags).await {
        // zbus turns the `Exists` reply into this error.
        Err(zbus::Error::NameTaken) => RequestNameReply::Exists,
        other => other?,
    };
    if matches!(reply, RequestNameReply::PrimaryOwner) {
        return Ok(());
    }
    let owner = owner_of(&DBusProxy::new(conn).await?, name).await;
    bail!("{}", name_refusal(name, &owner, replace))
}

/// Takes both bus names or neither. The control name goes first and is never
/// replaced: whoever holds it receives `bwss unlock --password-stdin`.
async fn claim_names(conn: &zbus::Connection, replace: bool) -> anyhow::Result<()> {
    claim(conn, CONTROL_NAME, false).await?;
    if let Err(e) = claim(conn, SECRETS_NAME, replace).await {
        let _ = conn.release_name(CONTROL_NAME).await;
        return Err(e);
    }
    Ok(())
}

/// The pinentry check that runs right before every start: `Err` says why not.
fn verify_pinentry(trust: &Trust, program: &str) -> Result<(), String> {
    trust.verify(std::path::Path::new(program)).map(|_| ()).map_err(|e| format!("{e:#}"))
}

/// Warns about each step of the process hardening that did not work.
fn log_hardening_failures(failures: impl IntoIterator<Item = String>) {
    for failure in failures {
        tracing::warn!("process hardening incomplete: {failure}");
    }
}

/// Pulls from the backend every `period`, the first time one period from now.
fn spawn_sync(d: Arc<Daemon>, period: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.tick().await;
        loop {
            tick.tick().await;
            d.refresh().await;
        }
    })
}

/// Pulls from the backend when `changes` is marked: the first mark waits
/// `window`, and every mark within it folds into that one pull.
fn spawn_live(d: Arc<Daemon>, mut changes: watch::Receiver<()>, window: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            tokio::time::sleep(window).await;
            changes.mark_unchanged();
            d.refresh().await;
        }
    })
}

/// Locks the keyring once it has been idle for more than `limit`, checking
/// every `poll`.
fn spawn_idle_lock(d: Arc<Daemon>, limit: Duration, poll: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(poll);
        loop {
            tick.tick().await;
            if d.keyring.lock().await.is_unlocked() && d.idle_for() > limit {
                d.lock().await;
            }
        }
    })
}

async fn run_daemon(replace: bool) -> anyhow::Result<()> {
    log_hardening_failures(hardening::harden());
    let paths = Paths::from_env();
    let trust = Trust::system()?;
    let config = config::load(&paths, &trust)?;
    config::migrate_index_derived(&paths).with_context(|| format!("{}", paths.derive_on().display()))?;
    for dir in [&paths.cache, &paths.state, &paths.tool_state] {
        fsutil::ensure_private_dir(dir).with_context(|| format!("{}", dir.display()))?;
    }
    let (backend, index, changes, locks): (Arc<dyn Backend>, _, _, _) = match config.backend {
        BackendKind::Memory => (Arc::new(MemoryBackend::new(config.memory_password.clone())), None, None, None),
        BackendKind::Bitwarden => {
            let profile = config.profile.as_deref().context("bwss serves no profile")?;
            for dir in [paths.profile_dir(profile), paths.devices(profile)] {
                fsutil::ensure_private_dir(&dir).with_context(|| format!("{}", dir.display()))?;
            }
            let origin = origin_of(&resolve_server_urls(&config.server_url)?.identity)?;
            let creds = config::load_credentials(&paths.credentials(profile), &trust.user, &origin)?;
            let b = BitwardenBackend::new(&config, creds, &paths)?;
            let (changes, locks) = (b.changes(), b.locks());
            (Arc::new(b), Some(paths.locked_index()), Some(changes), Some(locks))
        }
    };
    let prompter = guarded_prompter(&config.pinentry, trust);
    let daemon = Daemon::new(Keyring::new(index, Some(paths.derive_on())), backend, prompter, config.clone());
    daemon.set_acl_state_path(paths.acl_confirmed());

    let conn = zbus::connection::Builder::session().build().await?;
    daemon.set_connection(conn.clone());
    dbus::serve(&daemon).await?;
    claim_names(&conn, replace).await?;
    tracing::info!("serving {SECRETS_NAME}");

    // Periodic pull from Bitwarden.
    spawn_sync(daemon.clone(), Duration::from_secs(config.sync_interval_seconds.max(30)));
    // Live pulls when the notifications hub reports a change; the timer above stays the fallback.
    if let Some(changes) = changes {
        spawn_live(daemon.clone(), changes, Duration::from_secs(2));
    }
    // The vault worker locked itself or stopped: so does the keyring.
    if let Some(locks) = locks {
        daemon.follow_backend_locks(locks);
    }
    // Idle lock.
    if config.lock_timeout_minutes > 0 {
        let limit = Duration::from_secs(config.lock_timeout_minutes.saturating_mul(60));
        spawn_idle_lock(daemon.clone(), limit, Duration::from_secs(30));
    }

    // Sleep and screen lock, from logind on the system bus.
    let d = daemon.clone();
    tokio::spawn(logind::run(move || {
        let d = d.clone();
        async move { d.lock().await }
    }));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    daemon.lock().await;
    Ok(())
}

/// What `bwss status` prints. The first line of `backend` is the summary; the
/// backend may add lines with what the user may want to fix (duplicates,
/// skipped items), which are indented.
fn status_lines(unlocked: bool, items: u32, backend: &str) -> Vec<String> {
    let (summary, details) = backend.split_once('\n').unwrap_or((backend, ""));
    let mut lines = vec![format!("{}, {items} item(s), {summary}", if unlocked { "unlocked" } else { "locked" })];
    lines.extend(details.lines().map(|line| format!("  {line}")));
    lines
}

async fn derive(mode: Switch) -> anyhow::Result<()> {
    let paths = Paths::from_env();
    let on = matches!(mode, Switch::On);
    if on && !confirm_on_terminal(&derive_question(&paths.locked_index()))? {
        bail!("not confirmed; derived attributes stay off");
    }
    config::set_derive(&paths, on).with_context(|| format!("{}", paths.derive_on().display()))?;
    // A running daemon rebuilds now, for off and on alike; none running has nothing to rebuild.
    let applied = match control().await {
        Ok(control) => control.call::<_, _, ()>("Sync", &()).await.is_ok(),
        Err(_) => false,
    };
    println!(
        "derived attributes are {} on this device{}",
        if on { "on" } else { "off" },
        if applied { "" } else { "; a running daemon applies it at its next sync" }
    );
    Ok(())
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    config::refuse_root(&fsutil::User::current().context("cannot tell which user this is")?)?;
    match cli.command {
        Command::Daemon { replace } => run_daemon(replace).await,
        Command::Unlock { password_stdin: true } => {
            let proxy = verified_control().await?;
            let password = read_line_secret("", true)?;
            proxy.call::<_, _, ()>("UnlockWithPassword", &(password.as_str(),)).await.context("unlock failed")?;
            println!("unlocked");
            Ok(())
        }
        Command::Unlock { password_stdin: false } => {
            let unlocked: bool = control().await?.call("UnlockInteractive", &()).await?;
            if !unlocked {
                bail!("unlock cancelled or failed");
            }
            println!("unlocked");
            Ok(())
        }
        Command::Lock => {
            control().await?.call::<_, _, ()>("Lock", &()).await?;
            println!("locked");
            Ok(())
        }
        Command::Sync { accept_rollback } => {
            let control = control().await?;
            if accept_rollback {
                let (unlocked, _, _): (bool, u32, String) = control
                    .call("Status", &())
                    .await
                    .context("the bwss daemon cannot be reached; nothing was accepted")?;
                for line in accept_rollbacks(unlocked, &answering()?.0).await? {
                    println!("{line}");
                }
            }
            control.call::<_, _, ()>("Sync", &()).await?;
            Ok(())
        }
        Command::Answer { id, answer } => {
            let control = control().await?;
            let done: String = control
                .call("AnswerQueued", &(id.as_str(), answer.wire()))
                .await
                .context("the answer was not taken; the change stays queued")?;
            println!("{done}");
            control.call::<_, _, ()>("Sync", &()).await?;
            Ok(())
        }
        Command::Status => {
            let (unlocked, items, backend): (bool, u32, String) = control().await?.call("Status", &()).await?;
            for line in status_lines(unlocked, items, &backend) {
                println!("{line}");
            }
            Ok(())
        }
        Command::Login { client_id, client_secret_stdin } => {
            let paths = Paths::from_env();
            let account = config::load_settings(&paths)?.account.with_context(|| {
                format!("bwss serves no profile: set `default` or `[bwss] profile` in {}", paths.config.display())
            })?;
            let origin = origin_of(&resolve_server_urls(&account.server_url)?.identity)?;
            let client_secret = read_line_secret("API key client_secret: ", client_secret_stdin)?;
            let path = paths.credentials(&account.profile);
            config::save_credentials(
                &path,
                &Credentials { identity_origin: origin.clone(), client_id, client_secret },
            )?;
            println!(
                "saved the API key of profile {} ({}, {origin}) in {}",
                account.profile,
                account.email,
                path.display()
            );
            Ok(())
        }
        Command::Acl { mode } => {
            let paths = Paths::from_env();
            let off = matches!(mode, Switch::Off);
            if off && !confirm_on_terminal(ACL_OFF_QUESTION)? {
                bail!("not confirmed; access control stays on");
            }
            config::set_acl_off(&paths, off).with_context(|| format!("{}", paths.acl_off().display()))?;
            println!(
                "access control is {} on this device; restart the bwss daemon to apply it",
                if off { "off" } else { "on" }
            );
            Ok(())
        }
        Command::Derive { mode } => derive(mode).await,
        Command::Index { command: IndexCommand::Derived { mode } } => {
            eprintln!(
                "`bwss index derived` is deprecated: use `bwss derive {}`",
                if matches!(mode, Switch::On) { "on" } else { "off" }
            );
            derive(mode).await
        }
        Command::Kdf { command: KdfCommand::Accept } => {
            let (storage, origin, prompter) = answering()?;
            kdf_accept(&storage, &origin, async |q: &str| pinentry_yes(&prompter, q).await).await?;
            println!("accepted on this device; unlock again");
            Ok(())
        }
        Command::Security { command: SecurityCommand::Accept { version } } => {
            let (storage, _, prompter) = answering()?;
            security_accept(&storage, version, async |q: &str| pinentry_yes(&prompter, q).await).await?;
            println!("accepted on this device; unlock again");
            Ok(())
        }
        Command::Config { command: ConfigCommand::Migrate } => {
            let paths = Paths::from_env();
            let mut ask = || {
                if std::io::stdin().is_terminal() { confirm_on_terminal(ACL_OFF_QUESTION) } else { Ok(false) }
            };
            for line in migrate::migrate(&paths, &Trust::system()?, &mut ask)? {
                println!("{line}");
            }
            Ok(())
        }
    }
}

/// bwss's log subscriber. tungstenite traces the raw WebSocket handshake,
/// whose request line carries the notifications hub's access token, so its
/// crates log at info and above only, whatever `filter` asks for.
fn log_subscriber<W>(filter: tracing_subscriber::EnvFilter, writer: W) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    use tracing_subscriber::{Layer, filter::filter_fn, layer::SubscriberExt};
    let quiet = filter_fn(|m| *m.level() <= tracing::Level::INFO || !m.target().contains("tungstenite"));
    let layer = tracing_subscriber::fmt::layer().with_writer(writer).with_filter(filter).with_filter(quiet);
    tracing_subscriber::registry().with(layer)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    use tracing_subscriber::util::SubscriberInitExt;
    let filter = tracing_subscriber::EnvFilter::try_from_env("BWSS_LOG").unwrap_or_else(|_| "info".into());
    log_subscriber(filter, std::io::stderr).init();
    match run(Cli::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bwss: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accept_rollback_needs_an_unlocked_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().as_os_str().to_owned();
        let storage = FileStorage::new(&Paths::with(|v| (v == "HOME").then(|| home.clone())), "p");
        let held = br#"[{"id":"gh","cipher":"c1","revision":"2026-01-01T00:00:00Z"}]"#;
        storage.save(ROLLBACKS_HELD, held).await.unwrap();
        let locked = accept_rollbacks(false, &storage).await.unwrap_err().to_string();
        assert!(locked.contains("the keyring is locked") && locked.contains("nothing was accepted"), "{locked}");
        assert_eq!(storage.load(ACCEPT_ROLLBACK).await.unwrap(), None, "no record while locked");

        let shown = accept_rollbacks(true, &storage).await.unwrap();
        assert_eq!(shown, ["accepting the server's version of gh (cipher c1, revision 2026-01-01T00:00:00Z)"]);
        assert_eq!(rollbacks(&storage, ACCEPT_ROLLBACK).await, rollbacks(&storage, ROLLBACKS_HELD).await);

        storage.remove(ACCEPT_ROLLBACK).await.unwrap();
        storage.remove(ROLLBACKS_HELD).await.unwrap();
        let none = accept_rollbacks(true, &storage).await.unwrap_err().to_string();
        assert!(none.contains("nothing to accept"), "{none}");
        assert_eq!(storage.load(ACCEPT_ROLLBACK).await.unwrap(), None);
    }

    #[test]
    fn answers_go_to_the_daemon_by_name() {
        let names = [AnswerArg::Login, AnswerArg::Separate, AnswerArg::Cancel].map(AnswerArg::wire);
        assert_eq!(names, ["login", "separate", "cancel"]);
    }

    #[test]
    fn only_yes_on_a_terminal_confirms() {
        let ask = |tty: bool, answer: &str| {
            let mut out = Vec::new();
            let r = confirm("Sure? ", tty, &mut answer.as_bytes(), &mut out);
            (r.map_err(|e| e.to_string()), String::from_utf8_lossy(&out).into_owned())
        };
        assert_eq!(ask(true, "yes\n"), (Ok(true), "Sure? ".to_owned()));
        assert_eq!(ask(true, " YES \n").0, Ok(true));
        assert_eq!(ask(true, "y\n").0, Ok(false));
        assert_eq!(ask(true, "").0, Ok(false));
        let (refused, said) = ask(false, "yes\n");
        assert!(refused.is_err_and(|e| e.contains("terminal")));
        assert!(said.is_empty(), "nothing is asked without a terminal");
    }

    #[tokio::test]
    async fn the_answers_to_an_unlock_need_a_question_and_a_yes() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().as_os_str().to_owned();
        let storage = FileStorage::new(&Paths::with(|v| (v == "HOME").then(|| home.clone())), "p");
        let err = kdf_accept(&storage, "o", async |_| Ok(true)).await.unwrap_err().to_string();
        assert_eq!(err, "no unlock waits for a KDF confirmation on this device");
        storage.save(KDF_OFFERED, br#"{"origin":"o","kdf":null}"#).await.unwrap();
        storage.save("kdf-pin", b"{").await.unwrap();
        assert!(kdf_accept(&storage, "o", async |_| Ok(false)).await.is_err());
        assert!(storage.load("kdf-pin").await.unwrap().is_some(), "a no keeps the pin");
        let failed = kdf_accept(&storage, "o", async |_| anyhow::bail!("pinentry is gone")).await.unwrap_err();
        assert_eq!(failed.to_string(), "pinentry is gone");
        kdf_accept(&storage, "o", async |_| Ok(true)).await.unwrap();
        assert!(storage.load("kdf-pin").await.unwrap().is_none());
        assert!(storage.load(KDF_OFFERED).await.unwrap().is_none());

        // An offer from another server is never accepted for this one.
        let weak = br#"{"origin":"https://elsewhere.example","kdf":{"type":"pbkdf2","iterations":5000}}"#;
        storage.save(KDF_OFFERED, weak).await.unwrap();
        let err = kdf_accept(&storage, "o", async |_| Ok(true)).await.unwrap_err().to_string();
        assert!(err.contains("came from https://elsewhere.example, not from the configured server o"), "{err}");
        assert!(storage.load("kdf-pin").await.unwrap().is_none(), "nothing pinned");
        // A pin that can be read is not forgotten as unreadable.
        profile::accept_kdf(&storage, dybw_core::crypto::KdfParams::Pbkdf2 { iterations: 600_000 }, "o").await.unwrap();
        storage.save(KDF_OFFERED, br#"{"origin":"o","kdf":null}"#).await.unwrap();
        let err = kdf_accept(&storage, "o", async |_| Ok(true)).await.unwrap_err().to_string();
        assert_eq!(err, "the KDF pin saved on this device can be read; there is nothing to forget");
        assert!(storage.load("kdf-pin").await.unwrap().is_some());

        let err = security_accept(&storage, 1, async |_| Ok(false)).await.unwrap_err().to_string();
        assert_eq!(err, "not confirmed; the version this device saw stays");
        assert!(storage.load("security-version").await.unwrap().is_none());
    }

    #[test]
    fn turning_derived_attributes_on_says_what_becomes_visible() {
        let q = derive_question(std::path::Path::new("/home/u/.cache/bwss/locked-index.json"));
        assert!(q.contains("usernames and first URIs") && q.contains("Every app on the session bus"), "{q}");
        assert!(q.contains("guessable offline"), "{q}");
        assert!(q.contains("~/.cache") && q.contains("/home/u/.cache/bwss/locked-index.json"), "{q}");
        assert!(q.ends_with("Type \"yes\" to turn it on: "), "{q}");
    }

    #[test]
    fn index_derived_stays_as_an_alias() {
        for args in ["derive on", "derive off", "index derived on", "index derived off"] {
            let argv = std::iter::once("bwss").chain(args.split(' '));
            assert!(Cli::try_parse_from(argv).is_ok(), "{args}");
        }
    }

    #[test]
    fn a_taken_name_says_who_holds_it_and_what_to_do() {
        let owner = "/usr/bin/python3 (pid 42)";
        let control = name_refusal(CONTROL_NAME, owner, true);
        assert!(control.contains(CONTROL_NAME) && control.contains(owner), "{control}");
        assert!(!control.contains("--replace"), "--replace never takes the control name: {control}");

        let secrets = name_refusal(SECRETS_NAME, owner, false);
        assert!(secrets.contains(owner) && secrets.contains("use --replace"), "{secrets}");
        let replaced = name_refusal(SECRETS_NAME, owner, true);
        assert!(replaced.contains(owner) && replaced.contains("does not allow replacement"), "{replaced}");
    }

    #[test]
    fn status_is_one_summary_line_then_the_backends_details_indented() {
        assert_eq!(status_lines(true, 3, "memory"), ["unlocked, 3 item(s), memory"]);
        assert_eq!(
            status_lines(false, 0, "bitwarden (me@example.org)\n2 duplicates\n1 item skipped"),
            ["locked, 0 item(s), bitwarden (me@example.org)", "  2 duplicates", "  1 item skipped"]
        );
        assert_eq!(status_lines(false, 1, "x\n"), ["locked, 1 item(s), x"], "no details, no extra lines");
    }

    /// A file the logs go into; `capture_logs` returns it.
    struct Captured {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
    }

    fn text(logs: &Captured) -> String {
        std::fs::read_to_string(&logs.path).unwrap()
    }

    /// Logs from here on go into the returned file until the guard is dropped.
    fn capture_logs() -> (Captured, tracing::subscriber::DefaultGuard) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let subscriber = tracing_subscriber::fmt()
            .with_writer(std::fs::File::create(&path).unwrap())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        (Captured { _dir: dir, path }, tracing::subscriber::set_default(subscriber))
    }

    #[test]
    fn each_failed_hardening_step_is_a_warning() {
        let (out, _guard) = capture_logs();
        log_hardening_failures(Vec::new());
        assert_eq!(text(&out), "", "nothing failed, nothing logged");
        log_hardening_failures(["PR_SET_DUMPABLE: boom".to_owned(), "RLIMIT_CORE: bang".to_owned()]);
        let text = text(&out);
        assert_eq!(text.matches("WARN").count(), 2, "{text}");
        assert!(text.contains("process hardening incomplete: PR_SET_DUMPABLE: boom"), "{text}");
        assert!(text.contains("process hardening incomplete: RLIMIT_CORE: bang"), "{text}");
    }

    #[test]
    fn a_pinentry_that_fails_the_check_is_refused_with_the_reason() {
        let trust = Trust::system().unwrap();
        let why = verify_pinentry(&trust, "/nonexistent/bwss-test/pinentry").unwrap_err();
        assert!(why.starts_with("pinentry /nonexistent/bwss-test/pinentry"), "{why}");
    }

    /// A daemon on a memory backend (password "pw"), unlocked, with no bus.
    async fn unlocked_daemon() -> (Arc<Daemon>, Arc<MemoryBackend>) {
        let backend = Arc::new(MemoryBackend::new("pw"));
        let prompter = Prompter::new("false", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), prompter, config::Config::default());
        d.unlock_with_password("pw").await.unwrap();
        (d, backend)
    }

    #[tokio::test(start_paused = true)]
    async fn the_backend_is_pulled_every_period_and_not_before() {
        let (out, _guard) = capture_logs();
        let (d, backend) = unlocked_daemon().await;
        // A locked backend under an unlocked keyring makes every pull log a failure.
        backend.lock().await;
        let pulls = || text(&out).matches("refresh failed").count();
        let task = spawn_sync(d, Duration::from_secs(100));
        tokio::time::sleep(Duration::from_secs(99)).await;
        assert_eq!(pulls(), 0, "the first pull is one period after the start, not at once");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(pulls(), 1);
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert_eq!(pulls(), 2);
        task.abort();
    }

    /// A daemon whose every pull is counted: its backend is locked under an
    /// unlocked keyring, so each pull logs a failure.
    async fn counted_pulls() -> (Arc<Daemon>, impl Fn() -> usize, impl Drop) {
        let (out, guard) = capture_logs();
        let (d, backend) = unlocked_daemon().await;
        backend.lock().await;
        (d, move || text(&out).matches("refresh failed").count(), guard)
    }

    #[tokio::test]
    async fn a_burst_of_messages_refreshes_once() {
        use crate::core_ports::events::{WsEvents, test_hub};
        use dybw_core::api::{Hub, HubOptions, hub_url, run_hub};
        let (d, pulls, _guard) = counted_pulls().await;
        // Five notifications 50 ms apart: with these options the core reports
        // each one, and only the 300 ms window folds them into one pull.
        let (base, _seen) = test_hub::serve(5, Duration::from_millis(50)).await;
        let (changes, follow) = watch::channel(());
        let live = spawn_live(d, follow, Duration::from_millis(300));
        let mut hub = Hub::new(HubOptions { settle_ms: 1, min_interval_ms: 1, ..HubOptions::default() }, "me".into());
        let url = async |_| Some(hub_url(&base, "token"));
        let notify = || changes.send_replace(());
        let hub = run_hub(&WsEvents, &crate::core_ports::clock::SystemClock, url, &mut hub, notify, || false);
        tokio::select! {
            () = hub => unreachable!("the hub runs until dropped"),
            () = tokio::time::sleep(Duration::from_millis(1500)) => {}
        }
        assert_eq!(pulls(), 1);
        // The backend gone (its sender dropped), the task ends.
        drop(changes);
        live.await.unwrap();
    }

    /// A hub that refuses every connection, counting the attempts.
    struct DeadHub(std::cell::Cell<usize>);

    impl dybw_core::ports::Events for DeadHub {
        type Socket = crate::core_ports::events::WsSocket;
        async fn connect(&self, _url: &str) -> Result<Self::Socket, dybw_core::ports::PortError> {
            self.0.set(self.0.get() + 1);
            Err(dybw_core::ports::PortError("refused".into()))
        }
    }

    /// A clock on tokio's (paused) time, so the hub's deadlines and sleeps agree.
    struct PausedClock(tokio::time::Instant);

    impl dybw_core::ports::Clock for PausedClock {
        fn now_ms(&self) -> i64 {
            i64::try_from(self.0.elapsed().as_millis()).unwrap()
        }
        async fn sleep_ms(&self, ms: u64) {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_hub_falls_back_to_the_timer() {
        use dybw_core::api::{Hub, HubOptions, run_hub};
        let (d, pulls, _guard) = counted_pulls().await;
        let (changes, follow) = watch::channel(());
        let live = spawn_live(d.clone(), follow, Duration::from_secs(2));
        let timer = spawn_sync(d, Duration::from_secs(300));
        let dead = DeadHub(std::cell::Cell::new(0));
        let mut hub = Hub::new(HubOptions::default(), "me".into());
        let url = async |_| Some("ws://hub.invalid/hub".to_owned());
        let notify = || changes.send_replace(());
        let clock = PausedClock(tokio::time::Instant::now());
        let hub = run_hub(&dead, &clock, url, &mut hub, notify, || false);
        tokio::select! {
            () = hub => unreachable!("the hub keeps trying"),
            () = tokio::time::sleep(Duration::from_secs(301)) => {}
        }
        // A refused first connect is retried at once with a renewed token, then backed off 2, 5, 15 and 60 s:
        // connects at 0, 0 (renewed), 2, 7, 22 and 82 s, the next at 382 s.
        assert_eq!(dead.0.get(), 6, "a dead hub is retried with back-off, not hammered");
        assert_eq!(pulls(), 1, "the timer pulled at 300 s; the dead hub reported nothing");
        live.abort();
        timer.abort();
    }

    #[test]
    fn the_systemd_unit_runs_the_binary_the_readme_installs() {
        let (unit, readme) = (include_str!("../contrib/bwss.service"), include_str!("../README.md"));
        assert!(readme.contains("\ninstall -Dm755 bwss ~/.local/bin/bwss\n"));
        assert!(unit.contains("\nExecStart=%h/.local/bin/bwss daemon\n"));
        // What it tells those who used `cargo install` still finds something to replace.
        assert!(readme.contains("\nsed -i 's|%h/.local/bin/bwss|%h/.cargo/bin/bwss|' "));
    }

    #[tokio::test]
    async fn the_hub_token_never_reaches_the_log() {
        use crate::core_ports::events::{WsEvents, test_hub};
        use dybw_core::ports::{EventSocket, Events};
        use tracing_subscriber::util::SubscriberInitExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let file = std::sync::Mutex::new(std::fs::File::create(&path).unwrap());
        // The most a user can ask for, tungstenite's handshake by name included.
        let filter = tracing_subscriber::EnvFilter::new("trace,tungstenite::handshake::client=trace");
        // Global, so tungstenite's `log` records come through tracing-log as in the daemon.
        log_subscriber(filter, file).try_init().unwrap();
        let (base, _seen) = test_hub::serve(0, Duration::ZERO).await;
        let url = dybw_core::api::hub_url(&base, "SENTINEL-TOKEN-b8");
        WsEvents.connect(&url).await.unwrap().close().await;
        tracing::trace!("after the handshake");
        let logged = std::fs::read_to_string(&path).unwrap();
        assert!(logged.contains("after the handshake"), "trace is on: {logged}");
        assert!(!logged.contains("SENTINEL-TOKEN-b8"), "{logged}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_keyring_is_locked_at_the_next_check() {
        let (d, _backend) = unlocked_daemon().await;
        let task = spawn_idle_lock(d.clone(), Duration::ZERO, Duration::from_secs(30));
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert!(!d.keyring.lock().await.is_unlocked());
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_keyring_used_within_the_limit_stays_unlocked() {
        let (d, _backend) = unlocked_daemon().await;
        let task = spawn_idle_lock(d.clone(), Duration::from_secs(3600), Duration::from_secs(30));
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(d.keyring.lock().await.is_unlocked());
        task.abort();
    }
}
