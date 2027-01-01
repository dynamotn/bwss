//! Shared daemon state and the operations behind the D-Bus objects.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dybw_core::vault::write::{HistoryAnswer, HistoryQuestion};
use tokio::sync::{Mutex, MutexGuard, watch};
use zbus::{Connection, OwnedObjectPath, message::Header, object_server::SignalEmitter};
use zeroize::Zeroizing;

use crate::acl::{CallerKind, Identities};
use crate::acl_confirm::{ConfirmSet, Mark};
use crate::backend::runner::own_attributes;
use crate::backend::{AclTrust, Backend, BackendError, question_text};
use crate::config::{AclMode, Config};
use crate::dbus::{CollectionObj, ItemObj, ServiceObj};
use crate::keyring::{Diff, Keyring};
use crate::model::{
    Attributes, ItemData, LOGIN_COLLECTION, SESSION_COLLECTION, Snapshot, escape_segment, now, unescape_segment,
};
use crate::prompter::{Confirm, Prompter};
use crate::session::Session;
use crate::sync::lock;

pub const SERVICE_PATH: &str = "/org/freedesktop/secrets";
pub const DEFAULT_ALIAS_PATH: &str = "/org/freedesktop/secrets/aliases/default";

pub fn collection_path(id: &str) -> String {
    format!("{SERVICE_PATH}/collection/{}", escape_segment(id))
}

pub fn item_path(collection: &str, id: &str) -> String {
    format!("{SERVICE_PATH}/collection/{}/{}", escape_segment(collection), escape_segment(id))
}

#[expect(clippy::expect_used, reason = "callers pass only paths built from constants and escaped segments")]
pub fn op(path: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(path.to_owned()).expect("valid object path")
}

pub fn no_prompt() -> OwnedObjectPath {
    op("/")
}

/// The emitter of signals from the object at `path`.
#[expect(clippy::expect_used, reason = "callers pass only paths built from constants and escaped segments")]
pub fn emitter(conn: &Connection, path: &str) -> SignalEmitter<'static> {
    SignalEmitter::new(conn, path.to_owned()).expect("valid object path")
}

/// Splits an object path into (collection, item).
pub fn parse_path(path: &str) -> Option<(String, Option<String>)> {
    if path == DEFAULT_ALIAS_PATH {
        return Some((LOGIN_COLLECTION.into(), None));
    }
    let rest = path.strip_prefix(&format!("{SERVICE_PATH}/collection/"))?;
    let mut parts = rest.split('/');
    let c = unescape_segment(parts.next().filter(|s| !s.is_empty())?)?;
    let i = match parts.next() {
        Some(seg) => Some(unescape_segment(seg)?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((c, i))
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.Secret.Error")]
pub enum SecretError {
    #[zbus(error)]
    ZBus(zbus::Error),
    IsLocked(String),
    NoSession(String),
    NoSuchObject(String),
    NotSupported(String),
    AccessDenied(String),
    Failed(String),
}

impl From<BackendError> for SecretError {
    fn from(e: BackendError) -> Self {
        match e {
            BackendError::Locked => SecretError::IsLocked(e.to_string()),
            BackendError::Conflict(why) => {
                tracing::info!("write refused: {why}");
                SecretError::Failed("the secret was changed elsewhere; try again".into())
            }
            other => SecretError::Failed(other.to_string()),
        }
    }
}

/// What the pinentry asks before a write to a login password (ADR 0016):
/// the item, what is lost, and the three answers.
fn history_prompt(label: &str, q: HistoryQuestion) -> String {
    let what = question_text(&crate::prompter::one_line(label), q);
    format!(
        "An application is making {what}.\n\n\
         Write to the login: the login password changes, and the old one goes to its history.\n\
         Keep the app's value separate: the value goes to a hidden field of its own; the login password and its \
         history stay as they are.\n\
         Cancel: nothing is written."
    )
}

/// The keyring locked while a write was in flight. The backend has already
/// stored the item, so the next unlock shows it.
fn locked_during_write() -> SecretError {
    SecretError::IsLocked("the keyring was locked during the write".into())
}

pub type SResult<T> = Result<T, SecretError>;

/// What a secret looks like on the wire: (session, parameters, value, content type).
pub type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// What a client asked to store.
pub struct NewItem {
    pub label: String,
    pub attributes: Attributes,
    pub secret: Zeroizing<Vec<u8>>,
    pub content_type: String,
    pub replace: bool,
}

/// Most sessions one bus client may hold; its oldest one goes first.
pub const SESSIONS_PER_OWNER: usize = 64;
/// Most sessions held by all clients together; beyond it, departed clients are
/// reaped and then the busiest client loses its oldest session.
pub const SESSIONS_TOTAL: usize = 4096;
/// How long a failed remote password attempt delays the next one.
pub const FAILED_UNLOCK_DELAY: Duration = Duration::from_secs(2);
/// Most outstanding prompt objects one bus client may hold.
pub const PROMPTS_PER_OWNER: usize = 16;

/// The oldest of one client's objects (by their creation sequence number) when
/// it already holds `cap` of them and so has to give one up for a new one.
pub fn oldest_to_evict(seqs: impl IntoIterator<Item = u64>, cap: usize) -> Option<u64> {
    let mut count = 0usize;
    let mut oldest: Option<u64> = None;
    for seq in seqs {
        count += 1;
        oldest = Some(oldest.map_or(seq, |o| o.min(seq)));
    }
    if count >= cap { oldest } else { None }
}

/// What registering one more prompt for a client has to do.
#[derive(Debug, PartialEq, Eq)]
pub enum PromptSlot {
    Free,
    /// Dismiss the prompt with this sequence number first.
    Evict(u64),
    /// Every prompt of the client is already running: refuse the new one.
    Full,
}

/// Decides about a new prompt for a client holding `held` prompts, each as
/// (sequence number, cannot be dismissed: running or not yet registered).
/// Only the others may be dismissed, the oldest of those first.
pub fn prompt_slot(held: impl IntoIterator<Item = (u64, bool)>, cap: usize) -> PromptSlot {
    let held: Vec<_> = held.into_iter().collect();
    if held.len() < cap {
        return PromptSlot::Free;
    }
    match oldest_to_evict(held.iter().filter(|(_, running)| !running).map(|(seq, _)| *seq), 1) {
        Some(seq) => PromptSlot::Evict(seq),
        None => PromptSlot::Full,
    }
}

/// The client holding the most of the given sessions (ties: the lowest name).
pub fn fattest_owner<'a>(owners: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for o in owners {
        *counts.entry(o).or_default() += 1;
    }
    counts.into_iter().max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0))).map(|(o, _)| o)
}

/// An outstanding prompt object.
pub struct PromptEntry {
    pub seq: u64,
    pub path: String,
    pub owner: String,
    /// `Prompt` was called: the action is running and cannot be dismissed.
    pub started: bool,
    /// The object is on the bus. Until then the entry only reserves a slot.
    pub registered: bool,
}

impl PromptEntry {
    /// Only a registered prompt that has not started can be dismissed.
    pub fn pinned(&self) -> bool {
        self.started || !self.registered
    }
}

/// The state of the caller's line in an item's ACL, on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// The caller is not listed.
    Absent,
    /// Listed and granted or confirmed on this device.
    Confirmed,
    /// Listed, and the user refused the line on this device.
    Denied,
    /// Listed, but synced in and not yet confirmed here.
    Unconfirmed,
}

/// How an access request is settled (design §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    /// Ask the user; "Always allow" is offered only when `always`.
    Ask {
        always: bool,
    },
    /// Ask once whether a line that synced in counts on this device.
    ConfirmLine,
}

/// The decision for a caller of `kind` whose line is in state `line`, when
/// the ACL applies at all. Unknown callers and interpreters are always
/// asked, never offered "Always allow", and no line ever counts for them.
pub fn decide(kind: CallerKind, line: Line) -> Decision {
    match (kind, line) {
        (CallerKind::Unknown | CallerKind::Interpreter, _) => Decision::Ask { always: false },
        (CallerKind::App | CallerKind::Script, Line::Confirmed) => Decision::Allow,
        (CallerKind::App | CallerKind::Script, Line::Denied) => Decision::Deny,
        (CallerKind::App | CallerKind::Script, Line::Unconfirmed) => Decision::ConfirmLine,
        (CallerKind::App | CallerKind::Script, Line::Absent) => Decision::Ask { always: true },
    }
}

/// The text of an access prompt, saying why "Always allow" is missing when it is.
fn ask_text(caller: &str, action: &str, label: &str, kind: CallerKind) -> String {
    let why = match kind {
        CallerKind::Unknown => "\n\nbwss cannot tell which application this is, so it asks every time.",
        CallerKind::Interpreter => {
            "\n\nThis program runs scripts and bwss cannot tell them apart, so it asks every time."
        }
        CallerKind::App | CallerKind::Script => "",
    };
    // The path comes from the caller's process and the label from whoever
    // wrote the item: neither may add lines or reorder the text.
    let who = crate::prompter::one_line(&crate::acl::describe(caller));
    let label = crate::prompter::one_line(label);
    format!("{who}\n\nwants to {action} the keyring item\n\n\"{label}\"{why}")
}

/// The text of the one-time question about a line that synced in.
fn confirm_line_text(caller: &str, action: &str, label: &str) -> String {
    let caller = crate::prompter::one_line(&crate::acl::describe(caller));
    let label = crate::prompter::one_line(label);
    format!(
        "Allow {caller}, granted on another device?\n\nIt wants to {action} the keyring item\n\n\"{label}\"\n\n\
         This is asked once on this device; a denial is remembered."
    )
}

pub struct OpenSession {
    pub seq: u64,
    pub owner: String,
    pub session: Session,
}

pub struct Daemon {
    pub keyring: Mutex<Keyring>,
    pub backend: Arc<dyn Backend>,
    pub prompter: Prompter,
    pub config: Config,
    conn: OnceLock<Connection>,
    pub sessions: std::sync::Mutex<HashMap<String, Arc<OpenSession>>>,
    /// Outstanding prompt objects.
    pub prompts: std::sync::Mutex<Vec<PromptEntry>>,
    /// The paths of the exported collections and items.
    pub registered: Mutex<BTreeSet<String>>,
    /// Changes of the keyring that `publish` has not shown yet. Each is added
    /// under the keyring lock, so they are in the order they were made.
    unpublished: std::sync::Mutex<VecDeque<Diff>>,
    /// Held while `unpublished` is worked off, one change after the other.
    publishing: Mutex<()>,
    /// Held by the one change of the object tree that tries (`change_tree`).
    /// Taken last, after `publishing` and `registered`; no property needs it.
    tree_turn: Mutex<()>,
    counter: AtomicU64,
    /// Bumped by every `lock`: an unlock that saw it change meanwhile is dropped.
    locks: AtomicU64,
    last_activity: std::sync::Mutex<Instant>,
    /// Only one interactive unlock (and one access prompt) at a time.
    unlock_gate: Mutex<()>,
    /// Serializes remote password attempts and spaces out the failed ones.
    failure_gate: Mutex<()>,
    confirm_gate: Mutex<()>,
    /// Held by whoever changes items, from reading the keyring to updating it,
    /// so no change starts from a copy that another one replaces meanwhile.
    /// Never held while the user is asked. Taken after `confirm_gate` and
    /// before `confirmed` and `keyring`; `lock` does not wait for it.
    write_gate: Mutex<()>,
    /// The same for the items of the session collection: they live in memory
    /// only, so their changes never wait for the server behind `write_gate`.
    /// The two are never held together.
    pub session_gate: Mutex<()>,
    /// The processes behind the bus names that called.
    identities: Identities,
    /// Where this device's ACL confirmations are kept (`None`: memory only).
    acl_state_path: OnceLock<PathBuf>,
    /// This device's ACL confirmations; loaded on first use after an unlock,
    /// dropped at every lock and unlock with the key that seals them.
    confirmed: Mutex<Option<ConfirmSet>>,
    /// Test seam: while set, adding a session or prompt object to the bus
    /// waits at it, so a test can make the client leave in between.
    #[cfg(test)]
    pub adding: std::sync::Mutex<Option<Arc<Gate>>>,
}

/// Where a task stops until a test lets it go on.
#[cfg(test)]
#[derive(Default)]
pub struct Gate {
    /// Notified when a task reaches the gate.
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl Daemon {
    pub fn new(keyring: Keyring, backend: Arc<dyn Backend>, prompter: Prompter, config: Config) -> Arc<Self> {
        Arc::new(Daemon {
            keyring: Mutex::new(keyring),
            backend,
            prompter,
            config,
            conn: OnceLock::new(),
            sessions: std::sync::Mutex::new(HashMap::new()),
            prompts: std::sync::Mutex::new(Vec::new()),
            registered: Mutex::new(BTreeSet::new()),
            unpublished: std::sync::Mutex::new(VecDeque::new()),
            publishing: Mutex::new(()),
            tree_turn: Mutex::new(()),
            counter: AtomicU64::new(1),
            locks: AtomicU64::new(0),
            last_activity: std::sync::Mutex::new(Instant::now()),
            unlock_gate: Mutex::new(()),
            failure_gate: Mutex::new(()),
            confirm_gate: Mutex::new(()),
            write_gate: Mutex::new(()),
            session_gate: Mutex::new(()),
            identities: Identities::default(),
            acl_state_path: OnceLock::new(),
            confirmed: Mutex::new(None),
            #[cfg(test)]
            adding: std::sync::Mutex::new(None),
        })
    }

    /// Waits at the test gate for adding objects, when one is set.
    #[cfg(test)]
    pub async fn before_adding(&self) {
        let gate = lock(&self.adding).clone();
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
    }

    pub fn set_connection(&self, conn: Connection) {
        let _ = self.conn.set(conn);
    }

    /// Keeps this device's ACL confirmations in `path` instead of memory.
    pub fn set_acl_state_path(&self, path: PathBuf) {
        let _ = self.acl_state_path.set(path);
    }

    /// Pins a unique name that just appeared on the bus.
    pub async fn name_appeared(&self, name: &str) {
        self.identities.appeared(self.conn(), name).await;
    }

    /// The executable behind the sender of `header`, or `acl::UNKNOWN`.
    pub async fn caller(&self, header: &Header<'_>) -> String {
        self.identities.caller_executable(self.conn(), header).await
    }

    #[expect(clippy::expect_used, reason = "set_connection runs before the first request is served")]
    pub fn conn(&self) -> &Connection {
        self.conn.get().expect("connection set at startup")
    }

    pub fn next_id(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::Relaxed)
    }

    pub fn touch(&self) {
        *lock(&self.last_activity) = Instant::now();
    }

    pub fn idle_for(&self) -> Duration {
        lock(&self.last_activity).elapsed()
    }

    pub fn session(&self, path: &str, caller: Option<&str>) -> SResult<Arc<OpenSession>> {
        let sessions = lock(&self.sessions);
        let s = sessions.get(path).ok_or_else(|| SecretError::NoSession(format!("no session {path}")))?;
        if caller.is_some_and(|c| c != s.owner) {
            return Err(SecretError::NoSession("the session belongs to another client".into()));
        }
        Ok(s.clone())
    }

    // --- object tree ---------------------------------------------------------

    /// Makes a `change` of zbus's object tree. Up to 6.11, zbus kept the tree locked
    /// while it read or set a property, and setting one can wait for the user or for
    /// a pull (RUSTSEC-2026-0752; docs/design.md §9). A change that waited in line
    /// for that lock would hold up every later call, so it only tries, again and
    /// again, and lets the calls through between. One change tries at a time: many,
    /// one after another, would leave no gap.
    ///
    /// Giving up a try is safe only while zbus's `object-manager` feature is off:
    /// `at` and `remove` then wait for nothing but the lock. With it they go on to
    /// send signals after the change, so a `remove` given up there may have removed
    /// the object already, and the next try would fail.
    pub async fn change_tree<F: Future>(&self, change: impl Fn() -> F) -> F::Output {
        let _turn = self.tree_turn.lock().await;
        loop {
            if let Ok(done) = tokio::time::timeout(Duration::from_millis(50), change()).await {
                return done;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Makes the exported objects match the keyring.
    pub async fn sync_objects(self: &Arc<Self>) -> zbus::Result<()> {
        // Taken before the keyring is read: an older reading applied after a
        // newer one would take a new item off the bus again.
        let mut registered = self.registered.lock().await;
        let (collections, items) = {
            let k = self.keyring.lock().await;
            (k.collections().map(|c| c.id.clone()).collect::<Vec<_>>(), k.item_refs())
        };
        let mut wanted: BTreeSet<String> = BTreeSet::new();
        wanted.insert(DEFAULT_ALIAS_PATH.into());
        for c in &collections {
            wanted.insert(collection_path(c));
        }
        for (c, i) in &items {
            wanted.insert(item_path(c, i));
        }
        let server = self.conn().object_server();
        for path in registered.difference(&wanted).cloned().collect::<Vec<_>>() {
            match parse_path(&path) {
                Some((_, Some(_))) => {
                    self.change_tree(|| server.remove::<ItemObj, _>(path.as_str())).await?;
                }
                _ => {
                    self.change_tree(|| server.remove::<CollectionObj, _>(path.as_str())).await?;
                }
            }
            registered.remove(&path);
        }
        for path in wanted.difference(&registered).cloned().collect::<Vec<_>>() {
            // Every wanted path was made by collection_path or item_path.
            let Some((c, item)) = parse_path(&path) else { continue };
            match item {
                Some(i) => {
                    self.change_tree(|| server.at(path.as_str(), ItemObj { daemon: self.clone(), id: i.clone() }))
                        .await?;
                }
                None => {
                    self.change_tree(|| {
                        server.at(path.as_str(), CollectionObj { daemon: self.clone(), id: c.clone() })
                    })
                    .await?;
                }
            }
            registered.insert(path);
        }
        Ok(())
    }

    /// Whether every object `diff` calls for is on the bus already: nothing
    /// came or went, and the task that created a changed item has added it.
    async fn objects_match(&self, diff: &Diff) -> bool {
        let Diff { created, changed, deleted, collections_created, collections_deleted } = diff;
        if !(created.is_empty()
            && deleted.is_empty()
            && collections_created.is_empty()
            && collections_deleted.is_empty())
        {
            return false;
        }
        let registered = self.registered.lock().await;
        changed.iter().all(|(c, i)| registered.contains(&item_path(c, i)))
    }

    /// Leaves `diff` to the next `publish`. Called with the keyring locked, by
    /// whoever made the change.
    fn changed(&self, diff: Diff) {
        // No bus yet (tests): nothing to export or signal.
        if self.conn.get().is_some() {
            lock(&self.unpublished).push_back(diff);
        }
    }

    /// Updates exported objects and tells clients what changed, for every
    /// change made so far. It waits for zbus's object tree, which older versions
    /// of zbus kept locked while they read or set a property: nothing a property needs may
    /// wait for this, and what a setter runs calls `publish_later`.
    pub async fn publish(self: &Arc<Self>) {
        let _turn = self.publishing.lock().await;
        loop {
            let next = lock(&self.unpublished).pop_front();
            let (Some(diff), Some(conn)) = (next, self.conn.get()) else { return };
            self.publish_one(conn, diff).await;
        }
    }

    /// `publish` in a task of its own.
    fn publish_later(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let d = self.clone();
        tokio::spawn(async move { d.publish().await })
    }

    async fn publish_one(self: &Arc<Self>, conn: &Connection, diff: Diff) {
        if !self.objects_match(&diff).await
            && let Err(e) = self.sync_objects().await
        {
            tracing::warn!("could not update D-Bus objects: {e}");
        }
        let service = emitter(conn, SERVICE_PATH);
        for c in &diff.collections_created {
            let _ = ServiceObj::collection_created(&service, op(&collection_path(c))).await;
        }
        for c in &diff.collections_deleted {
            let _ = ServiceObj::collection_deleted(&service, op(&collection_path(c))).await;
        }
        for (list, kind) in [(&diff.created, 0), (&diff.changed, 1), (&diff.deleted, 2)] {
            for (c, i) in list.iter() {
                let e = emitter(conn, &collection_path(c));
                let path = op(&item_path(c, i));
                let _ = match kind {
                    0 => CollectionObj::item_created(&e, path).await,
                    1 => CollectionObj::item_changed(&e, path).await,
                    _ => CollectionObj::item_deleted(&e, path).await,
                };
            }
        }
    }

    // --- locking ---------------------------------------------------------------

    pub async fn unlock_with_password(self: &Arc<Self>, password: &str) -> Result<(), BackendError> {
        let locks = self.locks.load(Ordering::SeqCst);
        let snap = self.backend.unlock(password).await?;
        // The user key may be a new one: nothing decided under the old one counts (ADR 0023).
        *self.confirmed.lock().await = None;
        let mut keyring = self.keyring.lock().await;
        // A lock came in while the backend unlocked: it wins. Checked under
        // the keyring, so a later lock finds this unlock done and undoes it.
        if self.locks.load(Ordering::SeqCst) != locks {
            drop((keyring, snap));
            self.forget_keys().await;
            return Err(BackendError::Locked);
        }
        self.changed(keyring.load(snap));
        drop(keyring);
        self.prune_confirmations().await;
        self.touch();
        // As in `lock`: the callers hold `unlock_gate`, and no unlock waits for a property set.
        let _ = tokio::time::timeout(Duration::from_secs(1), self.publish_later()).await;
        tracing::info!("keyring unlocked");
        Ok(())
    }

    /// Like `unlock_with_password` for remote callers: password attempts take
    /// turns and a failed one makes the next wait 2 s. When the keyring is
    /// already unlocked it succeeds at once without trying the password.
    /// This is a speed bump against processes of the same user, and the
    /// penalty does not hold `unlock_gate`, so the interactive unlock is never
    /// queued behind the penalty.
    pub async fn unlock_with_password_throttled(self: &Arc<Self>, password: &str) -> Result<(), BackendError> {
        let _turn = self.failure_gate.lock().await;
        // The gate is held for the attempt only, never for the penalty, and it
        // keeps this from running at the same time as the interactive unlock.
        let result = {
            let _gate = self.unlock_gate.lock().await;
            // Already unlocked: nothing to try, so nothing to penalize, and
            // the backend does not decrypt everything again.
            if self.keyring.lock().await.is_unlocked() {
                return Ok(());
            }
            self.unlock_with_password(password).await
        };
        if result.is_err() {
            tokio::time::sleep(FAILED_UNLOCK_DELAY).await;
        }
        result
    }

    /// `unlock_interactive` for remote callers (`bwss unlock`): requests take
    /// the same turns as password attempts, and one that ends locked makes the
    /// next wait, so a control client cannot keep a pinentry dialog in the
    /// user's face. Secret Service prompts (`Service.Unlock`) are not throttled.
    pub async fn unlock_interactive_throttled(self: &Arc<Self>) -> bool {
        let _turn = self.failure_gate.lock().await;
        let unlocked = self.unlock_interactive().await;
        if !unlocked {
            tokio::time::sleep(FAILED_UNLOCK_DELAY).await;
        }
        unlocked
    }

    /// Adds a session, first making room under the per-client cap. At the
    /// global cap it does not add it unless `force`, which then closes the
    /// oldest session of the client holding the most. Returns the paths of the
    /// sessions that were dropped and whether the new one was added.
    pub fn admit_session(&self, open: Arc<OpenSession>, path: &str, force: bool) -> (Vec<String>, bool) {
        let mut sessions = lock(&self.sessions);
        let mut dropped = Vec::new();
        let mut drop_oldest_of = |sessions: &mut HashMap<String, Arc<OpenSession>>, owner: &str, cap: usize| {
            let mine = sessions.iter().filter(|(_, s)| s.owner == owner).map(|(p, s)| (s.seq, p.clone()));
            if let Some(oldest) = oldest_to_evict(mine.clone().map(|(seq, _)| seq), cap)
                && let Some((_, p)) = mine.clone().find(|(seq, _)| *seq == oldest)
            {
                sessions.remove(&p);
                dropped.push(p);
            }
        };
        drop_oldest_of(&mut sessions, &open.owner, SESSIONS_PER_OWNER);
        if sessions.len() >= SESSIONS_TOTAL {
            if !force {
                return (dropped, false);
            }
            let fattest = fattest_owner(sessions.values().map(|s| s.owner.as_str())).map(str::to_owned);
            if let Some(owner) = fattest {
                drop_oldest_of(&mut sessions, &owner, 1);
            }
        }
        sessions.insert(path.to_owned(), open);
        (dropped, true)
    }

    /// Unique bus names that hold sessions or prompts.
    pub fn known_owners(&self) -> BTreeSet<String> {
        let sessions = lock(&self.sessions);
        let prompts = lock(&self.prompts);
        sessions.values().map(|s| s.owner.clone()).chain(prompts.iter().map(|p| p.owner.clone())).collect()
    }

    /// Frees everything a client held, once it left the bus. Its prompts drop
    /// their action (and any pending secret), started ones included: a
    /// password still being asked for may unlock the keyring, but nothing
    /// the client asked for runs.
    pub async fn drop_owner(&self, owner: &str) {
        self.remove_owned(self.forget_owner(owner)).await;
    }

    /// The part of `drop_owner` that waits for nothing: the paths of the
    /// sessions and prompts left for `remove_owned`.
    pub fn forget_owner(&self, owner: &str) -> (Vec<String>, Vec<String>) {
        tracing::debug!(owner = %owner, "a client left the bus; dropping its sessions and prompts");
        self.identities.forget(owner);
        let sessions: Vec<String> = {
            let mut sessions = lock(&self.sessions);
            let paths: Vec<String> =
                sessions.iter().filter(|(_, s)| s.owner == owner).map(|(p, _)| p.clone()).collect();
            for p in &paths {
                sessions.remove(p);
            }
            paths
        };
        let prompts: Vec<String> = {
            let mut prompts = lock(&self.prompts);
            let paths = prompts.iter().filter(|p| p.owner == owner).map(|p| p.path.clone()).collect();
            prompts.retain(|p| p.owner != owner);
            paths
        };
        (sessions, prompts)
    }

    /// Takes these sessions and prompts off the bus.
    pub async fn remove_owned(&self, (sessions, prompts): (Vec<String>, Vec<String>)) {
        let server = self.conn().object_server();
        for p in sessions {
            let _ = self.change_tree(|| server.remove::<crate::dbus::SessionObj, _>(p.as_str())).await;
        }
        for p in prompts {
            crate::dbus::PromptObj::cancel(self, &p).await;
        }
    }

    /// Drops the sessions and prompts of every client no longer on the bus.
    pub async fn reap_departed(&self) {
        let Ok(bus) = zbus::fdo::DBusProxy::new(self.conn()).await else { return };
        let mut names = self.known_owners();
        names.extend(self.identities.names());
        for owner in names {
            let Ok(name) = zbus::names::BusName::try_from(owner.as_str()) else { continue };
            if matches!(bus.name_has_owner(name).await, Ok(false)) {
                self.drop_owner(&owner).await;
            }
        }
    }

    /// Asks for the master password; returns false when the user gave up.
    pub async fn unlock_interactive(self: &Arc<Self>) -> bool {
        let _gate = self.unlock_gate.lock().await;
        if self.keyring.lock().await.is_unlocked() {
            return true;
        }
        let mut error: Option<String> = None;
        for _ in 0..3 {
            let description = match self.config.backend {
                crate::config::BackendKind::Bitwarden => {
                    format!(
                        "An application wants to use your keyring.\n\nEnter the Bitwarden master password for {}.",
                        self.config.email
                    )
                }
                crate::config::BackendKind::Memory => "An application wants to use your keyring.".to_owned(),
            };
            let password = match self.prompter.password(&description, error.as_deref()).await {
                Ok(Some(p)) => p,
                Ok(None) => return false,
                Err(e) => {
                    tracing::warn!("prompt failed: {e}");
                    return false;
                }
            };
            match self.unlock_with_password(&password).await {
                Ok(()) => return true,
                Err(BackendError::WrongPassword) => error = Some("Wrong password, try again.".into()),
                Err(e) => error = Some(e.to_string()),
            }
        }
        false
    }

    pub async fn lock(self: &Arc<Self>) {
        self.locks.fetch_add(1, Ordering::SeqCst);
        let was_unlocked = {
            let mut k = self.keyring.lock().await;
            let was_unlocked = k.is_unlocked();
            if was_unlocked {
                let before = k.item_refs();
                k.lock();
                let after: BTreeSet<(String, String)> = k.item_refs().into_iter().collect();
                let deleted = before.into_iter().filter(|r| !after.contains(r)).collect();
                self.changed(Diff { deleted, ..Default::default() });
            }
            was_unlocked
        };
        // Even when the keyring is not unlocked: an unlock in flight may hold keys.
        self.forget_keys().await;
        if !was_unlocked {
            return;
        }
        // Everything is locked by now. Whatever keeps the object tree or the
        // bus busy, no lock or shutdown waits for it longer than this.
        let _ = tokio::time::timeout(Duration::from_secs(1), self.publish_later()).await;
        tracing::info!("keyring locked");
    }

    /// Makes the backend forget its keys, and drops the confirmation set with
    /// its own: after the backend, so no reader can open the set again.
    async fn forget_keys(&self) {
        self.backend.lock().await;
        *self.confirmed.lock().await = None;
    }

    /// Locks the keyring whenever `locks` is marked or closes: the backend
    /// locked itself or stopped, and the keyring must not serve what it holds.
    pub fn follow_backend_locks(self: &Arc<Self>, mut locks: watch::Receiver<()>) -> tokio::task::JoinHandle<()> {
        let d = self.clone();
        tokio::spawn(async move {
            while locks.changed().await.is_ok() {
                tracing::warn!("the vault locked itself; the keyring is locked");
                d.lock().await;
            }
            tracing::warn!("the vault worker stopped; the keyring is locked");
            d.lock().await;
        })
    }

    pub async fn refresh(self: &Arc<Self>) {
        // A write stored meanwhile would be missing from the snapshot, and the
        // next change of that item would then put the old secret back.
        let gate = self.write_gate.lock().await;
        let locks = self.locks.load(Ordering::SeqCst);
        if !self.keyring.lock().await.is_unlocked() {
            return;
        }
        let snap = match self.backend.refresh().await {
            Ok(snap) => snap,
            Err(e) => {
                tracing::debug!("refresh failed: {e}");
                // It may have sent or dropped queued changes before that.
                return self.resync(gate).await;
            }
        };
        self.show(gate, locks, snap).await;
        self.publish().await;
    }

    /// Takes over what the backend shows, when it changed by more than the
    /// daemon knows of, before any other change starts from the old copy.
    async fn resync(self: &Arc<Self>, gate: MutexGuard<'_, ()>) {
        let locks = self.locks.load(Ordering::SeqCst);
        // What it could not take over would count as handed out all the same.
        if !self.keyring.lock().await.is_unlocked() {
            return;
        }
        let snap = self.backend.view_changes().await.unwrap_or_default();
        self.show(gate, locks, snap).await;
        self.publish_later();
    }

    /// Replaces the keyring with `snap`, read under the write gate `gate`
    /// when `locks` was the count of locks. The caller publishes.
    async fn show(&self, gate: MutexGuard<'_, ()>, locks: u64, snap: Option<Snapshot>) {
        let Some(snap) = snap else { return };
        let mut keyring = self.keyring.lock().await;
        // Read before a lock that came in meanwhile: loading it would unlock again.
        if self.locks.load(Ordering::SeqCst) != locks || !keyring.is_unlocked() {
            return;
        }
        self.changed(keyring.load(snap));
        drop(keyring);
        self.prune_confirmations().await;
        drop(gate);
    }

    /// Passes on the result of a backend write. One that failed can have
    /// changed what the backend shows all the same (it reread the item, or
    /// deleted some of several): that is taken over first.
    async fn written<'g, T>(
        self: &Arc<Self>,
        gate: MutexGuard<'g, ()>,
        result: Result<T, BackendError>,
    ) -> Result<(MutexGuard<'g, ()>, T), BackendError> {
        match result {
            Ok(value) => Ok((gate, value)),
            Err(e) => {
                self.resync(gate).await;
                Err(e)
            }
        }
    }

    // --- access control -------------------------------------------------------------

    /// Checks that `caller` may use the item, asking the user when needed.
    /// Returns whether it was the user who allowed this very request, rather
    /// than a line in the item.
    pub async fn authorize(self: &Arc<Self>, caller: &str, item_id: &str, action: &str) -> SResult<bool> {
        let (mut decision, mut label) = self.decision(caller, item_id).await?;
        let _gate = match decision {
            Decision::Allow | Decision::Deny => None,
            Decision::Ask { .. } | Decision::ConfirmLine => {
                let gate = self.confirm_gate.lock().await;
                // An earlier prompt may have settled it meanwhile.
                (decision, label) = self.decision(caller, item_id).await?;
                Some(gate)
            }
        };
        let denied = || SecretError::AccessDenied(format!("{caller} was denied access to \"{label}\""));
        match decision {
            Decision::Allow => Ok(false),
            Decision::Deny => Err(denied()),
            Decision::ConfirmLine => match self.ask(&confirm_line_text(caller, action, &label), false).await {
                // Only the user's own answer is remembered; a prompt that
                // failed or timed out denies this request and nothing more.
                None => Err(denied()),
                Some(Confirm::Deny) => {
                    self.remember(item_id, caller, Mark::Denied).await;
                    Err(denied())
                }
                Some(Confirm::Once | Confirm::Always) => {
                    self.remember(item_id, caller, Mark::Confirmed).await;
                    Ok(true)
                }
            },
            Decision::Ask { always } => {
                let text = ask_text(caller, action, &label, crate::acl::kind(caller));
                match self.ask(&text, always).await {
                    None | Some(Confirm::Deny) => Err(denied()),
                    Some(Confirm::Always) if always => {
                        self.grant(caller, item_id).await;
                        Ok(true)
                    }
                    Some(Confirm::Once | Confirm::Always) => Ok(true),
                }
            }
        }
    }

    /// The gate that serializes changes of the items in `collection`.
    fn gate(&self, collection: &str) -> &Mutex<()> {
        if collection == SESSION_COLLECTION { &self.session_gate } else { &self.write_gate }
    }

    /// The gate for changes of item `id`, which never moves to or from the
    /// session collection. For an unknown one either will do.
    async fn gate_of(&self, id: &str) -> &Mutex<()> {
        let k = self.keyring.lock().await;
        self.gate(k.item(id).map_or(LOGIN_COLLECTION, |i| &i.collection))
    }

    /// Takes `gate` once `caller` may `action` every item that `find` names.
    /// That is settled under the gate, as a line that allowed it can be revoked
    /// while the caller waits: each item needs a line that counts now, or the
    /// user's own yes to this request, which is kept in `agreed`. The user is
    /// asked with the gate released, then everything is looked up again.
    /// It ends: another pass takes a new yes from the user, or a line that was
    /// restored and revoked again since the last one.
    async fn permit<'g>(
        self: &Arc<Self>,
        gate: &'g Mutex<()>,
        (caller, action): (&str, &str),
        find: impl Fn(&Keyring) -> SResult<Vec<String>>,
        agreed: &mut BTreeSet<String>,
    ) -> SResult<(MutexGuard<'g, ()>, Vec<String>)> {
        loop {
            let held = gate.lock().await;
            let ids = find(&*self.keyring.lock().await)?;
            let mut open = None;
            for id in ids.iter().filter(|id| !agreed.contains(*id)) {
                if self.decision(caller, id).await?.0 != Decision::Allow {
                    open = Some(id.clone());
                    break;
                }
            }
            let Some(id) = open else { return Ok((held, ids)) };
            drop(held);
            if self.authorize(caller, &id, action).await? {
                agreed.insert(id);
            }
        }
    }

    /// Stores `item` in the backend (a session item stays in memory) and gives
    /// its gate back with the item to keep, which is the backend's: the
    /// next change of an item kept as sent would undo what was merged in. When
    /// the write raises a history question (ADR 0016), the gate is released,
    /// the user's answer is added to `answers`, and `None` tells the caller to
    /// start over from the keyring as it is then; the last answer goes along
    /// with that write.
    async fn store<'g>(
        self: &Arc<Self>,
        gate: MutexGuard<'g, ()>,
        item: &ItemData,
        answers: &mut Vec<(HistoryQuestion, HistoryAnswer)>,
    ) -> Result<Option<(MutexGuard<'g, ()>, ItemData)>, BackendError> {
        if item.collection == SESSION_COLLECTION {
            return Ok(Some((gate, item.clone())));
        }
        let stored = match answers.last() {
            None => self.backend.put_item(item).await,
            Some(answer) => self.backend.put_item_answered(item, *answer).await,
        };
        let Err(BackendError::Ask(q)) = stored else {
            let (gate, shown) = self.written(gate, stored).await?;
            // Revoked elsewhere: what this device decided about the line goes with it (§6).
            for line in item.acl.iter().filter(|line| !shown.acl.contains(line)) {
                self.remember(&item.id, line, Mark::None).await;
            }
            return Ok(Some((gate, shown)));
        };
        drop(gate);
        // A write meets a second question only when its copy changed meanwhile.
        if answers.len() == 2 {
            return Err(BackendError::Unavailable("the item keeps changing elsewhere; try again".into()));
        }
        answers.push((q, self.ask_history(&item.label, q).await?));
        Ok(None)
    }

    /// `bwss answer`: puts an answer on the queued change of `id` (ADR 0016).
    /// The command line alone is no consent: `login` and `separate` count
    /// only once the user gives the same answer in this daemon's pinentry, to
    /// the same question a live write asks. `cancel` writes nothing, so it
    /// needs no confirmation.
    pub async fn answer_queued(self: &Arc<Self>, id: &str, answer: &str) -> SResult<String> {
        let wanted = match answer {
            "login" => Some(HistoryAnswer::WriteToLogin),
            "separate" => Some(HistoryAnswer::KeepSeparate),
            "cancel" => None,
            other => return Err(SecretError::Failed(format!("unknown answer {other:?}"))),
        };
        let stays = |why: &str| SecretError::Failed(format!("{why}; the change stays queued"));
        let question =
            self.backend.queued_question(id).await?.ok_or_else(|| stays(&format!("no queued change of {id} waits")))?;
        if let Some(wanted) = wanted {
            let label = self.keyring.lock().await.item(id).map_or_else(|| id.to_owned(), |i| i.label.clone());
            match self.prompter.history(&history_prompt(&label, question)).await {
                Ok(Some(given)) if given == wanted => {}
                Ok(_) => return Err(stays("not confirmed in the pinentry")),
                Err(e) => return Err(stays(&format!("the pinentry could not ask ({e})"))),
            }
        }
        let gate = self.write_gate.lock().await;
        let answered = self.backend.answer_queued(id, question, wanted).await;
        let (gate, ()) = self.written(gate, answered).await?;
        // A cancelled secret is no longer served, nor sent with the next change.
        self.resync(gate).await;
        Ok(format!("answered {} for {id}: {answer}", question.code()))
    }

    /// The user's answer to a history question; cancel, or a prompt that
    /// could not be put, writes nothing.
    async fn ask_history(&self, label: &str, q: HistoryQuestion) -> Result<HistoryAnswer, BackendError> {
        let text = history_prompt(label, q);
        match self.prompter.history(&text).await {
            Ok(Some(answer)) => Ok(answer),
            Ok(None) => Err(BackendError::Rejected("cancelled: nothing was written".into())),
            Err(e) => {
                tracing::warn!("prompt failed: {e}");
                Err(BackendError::Rejected(format!(
                    "this change needs your answer, which could not be asked ({e}): nothing was written"
                )))
            }
        }
    }

    /// The user's answer; `None` when the prompt failed or timed out.
    async fn ask(&self, text: &str, offer_always: bool) -> Option<Confirm> {
        self.prompter.confirm(text, offer_always).await.inspect_err(|e| tracing::warn!("prompt failed: {e}")).ok()
    }

    /// The decision for `caller` on the item, and the item's label.
    async fn decision(&self, caller: &str, item_id: &str) -> SResult<(Decision, String)> {
        let (label, listed, collection) = {
            let k = self.keyring.lock().await;
            let item = k.item(item_id).ok_or_else(|| SecretError::IsLocked("the item is locked".into()))?;
            (item.label.clone(), item.acl.iter().any(|a| a == caller), item.collection.clone())
        };
        if self.config.acl == AclMode::Off || collection == SESSION_COLLECTION {
            return Ok((Decision::Allow, label));
        }
        let kind = crate::acl::kind(caller);
        let line = match kind {
            CallerKind::App | CallerKind::Script => self.line(caller, item_id, listed).await?,
            CallerKind::Unknown | CallerKind::Interpreter => Line::Absent,
        };
        Ok((decide(kind, line), label))
    }

    /// Runs `f` on this device's confirmation set, opening it if needed.
    /// `Ok(None)` when the backend's lines need no confirmation. The key is
    /// asked for under the set's lock, so a lock in between cannot leave a
    /// set open behind it. An open set is used without asking the backend,
    /// which may be busy for long: it is valid until `forget_keys` or the
    /// next unlock drops it, and a locked keyring has no item to decide about.
    async fn with_confirmations<R>(&self, f: impl FnOnce(&mut ConfirmSet) -> R) -> Result<Option<R>, BackendError> {
        let mut guard = self.confirmed.lock().await;
        if guard.is_none() {
            let AclTrust::PerDevice(key) = self.backend.acl_trust().await? else { return Ok(None) };
            *guard = Some(ConfirmSet::open(self.acl_state_path.get().cloned(), key));
        }
        Ok(guard.as_mut().map(f))
    }

    /// The state of `caller`'s line in the item on this device. When the line
    /// is gone from the item, so is whatever this device decided about it.
    async fn line(&self, caller: &str, item_id: &str, listed: bool) -> SResult<Line> {
        let state = self
            .with_confirmations(|set| match (listed, set.mark(item_id, caller)) {
                (true, Mark::Confirmed) => Line::Confirmed,
                (true, Mark::Denied) => Line::Denied,
                (true, Mark::None) => Line::Unconfirmed,
                (false, Mark::None) => Line::Absent,
                (false, Mark::Confirmed | Mark::Denied) => {
                    set.set(item_id, caller, Mark::None);
                    Line::Absent
                }
            })
            .await?;
        Ok(state.unwrap_or(if listed { Line::Confirmed } else { Line::Absent }))
    }

    /// Records this device's decision about `caller`'s line in the item.
    async fn remember(&self, item_id: &str, caller: &str, mark: Mark) {
        if let Err(e) = self.with_confirmations(|set| set.set(item_id, caller, mark)).await {
            tracing::info!("access decision not recorded: {e}");
        }
    }

    /// Drops the decisions about lines no item holds any more, after the
    /// keyring was rebuilt from the backend.
    async fn prune_confirmations(&self) {
        let lines: Vec<(String, String)> = {
            let k = self.keyring.lock().await;
            k.item_refs()
                .iter()
                .filter_map(|(_, id)| k.item(id))
                .flat_map(|i| i.acl.iter().map(|l| (i.id.clone(), l.clone())))
                .collect()
        };
        let pruned = self.with_confirmations(|set| set.retain(lines.iter().map(|(i, l)| (i.as_str(), l.as_str()))));
        if let Err(e) = pruned.await {
            tracing::info!("access decisions not pruned: {e}");
        }
    }

    /// "Always allow": adds `caller` to the item's ACL, which syncs, and
    /// records that this device granted it.
    pub async fn grant(self: &Arc<Self>, caller: &str, item_id: &str) {
        let mut answers = Vec::new();
        loop {
            let gate = self.write_gate.lock().await;
            let updated = {
                let mut k = self.keyring.lock().await;
                let Some(mut item) = k.item(item_id).cloned() else { return };
                if !item.acl.iter().any(|a| a == caller) {
                    item.acl.push(caller.to_owned());
                }
                k.upsert(item.clone());
                item
            };
            self.remember(item_id, caller, Mark::Confirmed).await;
            match self.store(gate, &updated, &mut answers).await {
                Ok(Some((_gate, item))) => {
                    let mut keyring = self.keyring.lock().await;
                    // The write may have merged in what another device changed.
                    if keyring.item(item_id).is_some_and(|before| *before != item) {
                        let r = (item.collection.clone(), item.id.clone());
                        self.changed(Diff { changed: vec![r], ..Default::default() });
                    }
                    keyring.upsert(item);
                    drop(keyring);
                    // A setter of Label or Attributes may be what asked for this grant.
                    self.publish_later();
                    return;
                }
                Ok(None) => {}
                Err(e) => return tracing::warn!("could not save the access rule: {e}"),
            }
        }
    }

    // --- item operations -------------------------------------------------------------

    pub fn encode_secret(&self, session_path: &str, secret: &[u8], content_type: &str) -> SResult<WireSecret> {
        let s = self.session(session_path, None)?;
        let (params, value) = s.session.encrypt(secret);
        Ok((op(session_path), params, value, content_type.to_owned()))
    }

    pub fn decode_secret(&self, secret: &WireSecret, caller: Option<&str>) -> SResult<(Zeroizing<Vec<u8>>, String)> {
        let s = self.session(secret.0.as_str(), caller)?;
        let plain = s.session.decrypt(&secret.1, &secret.2).map_err(|e| SecretError::Failed(e.to_string()))?;
        let ct = if secret.3.is_empty() { "text/plain".to_owned() } else { secret.3.clone() };
        Ok((plain, ct))
    }

    /// The id of the item a `CreateItem` with `replace` updates, if there is one.
    fn replaced(k: &Keyring, collection: &str, new: &NewItem) -> SResult<Option<String>> {
        if k.collection(collection).is_none() {
            return Err(SecretError::NoSuchObject(format!("no collection {collection}")));
        }
        if k.collection_locked(collection) {
            return Err(SecretError::IsLocked("the collection is locked".into()));
        }
        // Same app attributes; derived ones (`bwss:*`) do not count (§5.1), except that a
        // `bwss:id` names the one item. No attributes at all name nothing: a new item.
        let wanted = own_attributes(&new.attributes);
        let id = new.attributes.get("bwss:id");
        if !new.replace || (id.is_none() && wanted.is_empty()) {
            return Ok(None);
        }
        let mut query = wanted.clone();
        query.extend(id.map(|v| ("bwss:id".to_owned(), v.clone())));
        let (unlocked, held) = k.search(&query, Some(collection));
        // A match that exists but cannot be read (a blob cipher) would
        // be stored again as a duplicate.
        if !held.is_empty() {
            return Err(SecretError::Failed("the item cannot be read now; try again later".into()));
        }
        Ok(unlocked.into_iter().map(|(_, id)| id).find(|found| {
            k.item(found).is_some_and(|i| {
                own_attributes(&i.attributes) == wanted && id.is_none_or(|v| i.attributes.get("bwss:id") == Some(v))
            })
        }))
    }

    /// A new item in `collection` as `new` describes it, created by `caller`.
    fn fresh_item(&self, collection: &str, new: &NewItem, caller: &str) -> ItemData {
        let id = crate::model::new_item_id();
        // The caller's `bwss:*` never reach the keyring: only the item's
        // own id, as a Bitwarden snapshot shows it (the memory backend shows none).
        let mut attributes = own_attributes(&new.attributes);
        if self.config.backend == crate::config::BackendKind::Bitwarden {
            attributes.insert("bwss:id".to_owned(), id.clone());
        }
        let t = now();
        ItemData {
            id,
            collection: collection.to_owned(),
            label: new.label.clone(),
            attributes,
            secret: new.secret.clone(),
            content_type: new.content_type.clone(),
            created: t,
            modified: t,
            // Only an identified executable or script file gets a line: a
            // bare interpreter's would cover every script it runs.
            acl: match crate::acl::kind(caller) {
                CallerKind::App | CallerKind::Script => vec![caller.to_owned()],
                CallerKind::Unknown | CallerKind::Interpreter => vec![],
            },
        }
    }

    /// Creates (or with `replace`, updates) an item. Returns its path.
    pub async fn create_item(
        self: &Arc<Self>,
        collection: &str,
        new: NewItem,
        caller: &str,
    ) -> SResult<OwnedObjectPath> {
        let find = |k: &Keyring| Ok(Self::replaced(k, collection, &new)?.into_iter().collect());
        let mut agreed = BTreeSet::new();
        // The item found last, and the answers about its history.
        let mut last = Vec::new();
        let mut answers = Vec::new();
        let path = loop {
            let (gate, found) = self.permit(self.gate(collection), (caller, "replace"), find, &mut agreed).await?;
            if found != last {
                answers.clear();
            }
            let existing = match found.first() {
                Some(id) => Some(self.unlocked_item(id).await?),
                None => None,
            };
            last = found;
            let is_new = existing.is_none();
            let item = match existing {
                Some(mut item) => {
                    item.label.clone_from(&new.label);
                    item.secret.clone_from(&new.secret);
                    item.content_type.clone_from(&new.content_type);
                    item.modified = now();
                    item
                }
                None => self.fresh_item(collection, &new, caller),
            };
            let Some((_gate, item)) = self.store(gate, &item, &mut answers).await? else { continue };
            if is_new && collection != SESSION_COLLECTION && item.acl.iter().any(|a| a == caller) {
                self.remember(&item.id, caller, Mark::Confirmed).await;
            }
            let path = op(&item_path(collection, &item.id));
            let r = vec![(collection.to_owned(), item.id.clone())];
            let mut keyring = self.keyring.lock().await;
            if !keyring.upsert(item) {
                return Err(locked_during_write());
            }
            self.changed(if is_new {
                Diff { created: r, ..Default::default() }
            } else {
                Diff { changed: r, ..Default::default() }
            });
            break path;
        };
        self.publish().await;
        self.touch();
        Ok(path)
    }

    /// Changes an item for `caller`, whose request the user knows as `action`,
    /// with `f`, which runs again on the item as it is then when the user had
    /// to be asked about the write.
    pub async fn update_item(
        self: &Arc<Self>,
        id: &str,
        (caller, action): (&str, &str),
        f: impl Fn(&mut ItemData),
    ) -> SResult<()> {
        let mut agreed = BTreeSet::new();
        let mut answers = Vec::new();
        loop {
            let one = |_: &Keyring| Ok(vec![id.to_owned()]);
            let (gate, _) = self.permit(self.gate_of(id).await, (caller, action), one, &mut agreed).await?;
            let mut item = self.unlocked_item(id).await?;
            f(&mut item);
            item.modified = now();
            let Some((_gate, item)) = self.store(gate, &item, &mut answers).await? else { continue };
            let r = (item.collection.clone(), item.id.clone());
            let mut keyring = self.keyring.lock().await;
            if !keyring.upsert(item) {
                return Err(locked_during_write());
            }
            self.changed(Diff { changed: vec![r], ..Default::default() });
            break;
        }
        // The setters of Label and Attributes run this.
        self.publish_later();
        self.touch();
        Ok(())
    }

    /// A copy of the item, if it is known and unlocked.
    async fn unlocked_item(&self, id: &str) -> SResult<ItemData> {
        let k = self.keyring.lock().await;
        k.item(id).cloned().ok_or_else(|| SecretError::IsLocked("the item is locked".into()))
    }

    pub async fn delete_item(self: &Arc<Self>, id: &str, caller: &str) -> SResult<()> {
        let one = |_: &Keyring| Ok(vec![id.to_owned()]);
        let (mut gate, _) = self.permit(self.gate_of(id).await, (caller, "delete"), one, &mut BTreeSet::new()).await?;
        let item = self.unlocked_item(id).await?;
        if item.collection != SESSION_COLLECTION {
            let deleted = self.backend.delete_item(&item).await;
            (gate, ()) = self.written(gate, deleted).await?;
        }
        {
            let mut keyring = self.keyring.lock().await;
            keyring.remove(id);
            self.changed(Diff { deleted: vec![(item.collection.clone(), item.id.clone())], ..Default::default() });
        }
        drop(gate);
        self.publish().await;
        Ok(())
    }

    pub async fn create_collection(self: &Arc<Self>, label: &str) -> SResult<OwnedObjectPath> {
        if !self.keyring.lock().await.is_unlocked() {
            return Err(SecretError::IsLocked("the keyring is locked".into()));
        }
        let gate = self.write_gate.lock().await;
        let created = self.backend.create_collection(label).await;
        let (gate, c) = self.written(gate, created).await?;
        let id = c.id.clone();
        {
            let mut keyring = self.keyring.lock().await;
            keyring.add_collection(c);
            self.changed(Diff { collections_created: vec![id.clone()], ..Default::default() });
        }
        drop(gate);
        self.publish().await;
        Ok(op(&collection_path(&id)))
    }

    /// Deletes a collection and its items: `caller` needs the permission it
    /// would need to delete each one of them.
    pub async fn delete_collection(self: &Arc<Self>, id: &str, caller: &str) -> SResult<()> {
        if id == LOGIN_COLLECTION || id == SESSION_COLLECTION {
            return Err(SecretError::NotSupported("built-in collections cannot be deleted".into()));
        }
        if !self.keyring.lock().await.is_unlocked() {
            return Err(SecretError::IsLocked("the keyring is locked".into()));
        }
        let items = |k: &Keyring| Ok(k.items_in(id));
        // Only these may go: the backend refuses when it knows of others.
        let (gate, authorized) = self.permit(&self.write_gate, (caller, "delete"), items, &mut BTreeSet::new()).await?;
        let deleted = self.backend.delete_collection(id, &authorized).await;
        let (gate, ()) = self.written(gate, deleted).await?;
        {
            let mut keyring = self.keyring.lock().await;
            let gone = keyring.remove_collection(id);
            self.changed(Diff {
                deleted: gone.into_iter().map(|i| (id.to_owned(), i)).collect(),
                collections_deleted: vec![id.to_owned()],
                ..Default::default()
            });
        }
        drop(gate);
        self.publish().await;
        Ok(())
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn parse_path_unescapes_ids() {
        assert_eq!(parse_path(&item_path("work/keys", "a b")), Some(("work/keys".into(), Some("a b".into()))));
        assert_eq!(parse_path(&collection_path("")), Some((String::new(), None)), "an empty id is `_`");
        assert_eq!(parse_path(DEFAULT_ALIAS_PATH), Some((LOGIN_COLLECTION.into(), None)));
        assert_eq!(parse_path(&format!("{SERVICE_PATH}/collection/_zz")), None);
        assert_eq!(parse_path(&format!("{SERVICE_PATH}/collection/login/_zz")), None, "a bad item segment");
        assert_eq!(parse_path(&format!("{}/more", item_path("login", "x"))), None, "below an item");
        assert_eq!(parse_path(&format!("{SERVICE_PATH}/collection/")), None, "no collection");
        assert_eq!(parse_path(&format!("{SERVICE_PATH}/session/s1")), None);
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn eviction_policy_takes_the_oldest_only_at_the_cap() {
        assert_eq!(oldest_to_evict([5, 3, 9], 4), None);
        assert_eq!(oldest_to_evict([5, 3, 9], 3), Some(3));
        assert_eq!(oldest_to_evict([], 1), None);
        assert_eq!(oldest_to_evict([7], 1), Some(7));
    }

    #[test]
    fn prompt_slot_dismisses_the_oldest_unstarted_prompt() {
        assert_eq!(prompt_slot([(1, false), (2, false)], 3), PromptSlot::Free);
        // The oldest is running, so the next oldest goes.
        assert_eq!(prompt_slot([(1, true), (2, false), (3, false)], 3), PromptSlot::Evict(2));
        assert_eq!(prompt_slot([(4, false), (2, false), (3, true)], 3), PromptSlot::Evict(2));
        assert_eq!(prompt_slot([(1, true), (2, true)], 2), PromptSlot::Full);
    }

    #[test]
    fn only_registered_idle_prompts_can_be_dismissed() {
        let entry = |started, registered| PromptEntry {
            seq: 1,
            path: String::new(),
            owner: String::new(),
            started,
            registered,
        };
        assert!(!entry(false, true).pinned());
        assert!(entry(true, true).pinned());
        assert!(entry(false, false).pinned(), "a placeholder must never be a victim");
        // A pinned oldest prompt is skipped in favour of the next one.
        assert_eq!(prompt_slot([(1, entry(false, false).pinned()), (2, false)], 2), PromptSlot::Evict(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_remote_attempt_waits_for_the_interactive_unlock_gate() {
        let (d, _backend) = gated_daemon(None).await;
        let gate = d.unlock_gate.lock().await;
        let attempt = {
            let d = d.clone();
            tokio::spawn(async move { d.unlock_with_password_throttled("pw").await })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!attempt.is_finished(), "the attempt must not run beside an interactive unlock");
        drop(gate);
        attempt.await.unwrap().unwrap();
    }

    #[test]
    fn fattest_owner_is_the_one_with_most_sessions() {
        assert_eq!(fattest_owner([":1.2", ":1.1", ":1.2", ":1.3"]), Some(":1.2"));
        assert_eq!(fattest_owner([":1.2", ":1.1"]), Some(":1.1"));
        assert_eq!(fattest_owner([]), None);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_password_attempts_take_turns_and_never_hold_the_unlock_gate() {
        let (d, _backend) = gated_daemon(None).await;
        d.lock().await;
        let start = tokio::time::Instant::now();
        let attempts: Vec<_> = (0..2)
            .map(|_| {
                let d = d.clone();
                tokio::spawn(async move { d.unlock_with_password_throttled("wrong").await.is_err() })
            })
            .collect();
        // While the penalty runs, the interactive unlock path is not blocked.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(d.unlock_gate.try_lock().is_ok(), "remote attempts must not hold the interactive gate");
        for a in attempts {
            assert!(a.await.unwrap());
        }
        assert!(start.elapsed() >= 2 * FAILED_UNLOCK_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_interactive_unlocks_take_turns_and_never_hold_the_unlock_gate() {
        // A prompter that cannot start: every interactive unlock fails at once.
        let prompter = Prompter::new("/nonexistent/bwss-test-pinentry", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), Arc::new(MemoryBackend::new("pw")), prompter, Config::default());
        let start = tokio::time::Instant::now();
        let attempts: Vec<_> = (0..2)
            .map(|_| {
                let d = d.clone();
                tokio::spawn(async move { d.unlock_interactive_throttled().await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(d.unlock_gate.try_lock().is_ok(), "the penalty must not hold the interactive gate");
        for a in attempts {
            assert!(!a.await.unwrap());
        }
        assert!(start.elapsed() >= 2 * FAILED_UNLOCK_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn a_remote_password_for_an_unlocked_keyring_is_not_tried() {
        let (d, backend) = gated_daemon(None).await;
        let before = backend.unlocks.load(Ordering::Relaxed);
        let start = tokio::time::Instant::now();
        for password in ["wrong", "pw"] {
            d.unlock_with_password_throttled(password).await.unwrap();
        }
        assert!(start.elapsed() < FAILED_UNLOCK_DELAY, "no penalty");
        assert_eq!(backend.unlocks.load(Ordering::Relaxed), before, "the backend was not asked again");
        assert!(d.keyring.lock().await.is_unlocked());
        // Locked again, a password is tried as before.
        d.lock().await;
        assert!(d.unlock_with_password_throttled("wrong").await.is_err());
        assert_eq!(backend.unlocks.load(Ordering::Relaxed), before + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn interactive_unlock_of_an_unlocked_keyring_succeeds_without_delay() {
        let (d, _backend) = gated_daemon(None).await;
        let start = tokio::time::Instant::now();
        assert!(d.unlock_interactive_throttled().await);
        assert!(start.elapsed() < FAILED_UNLOCK_DELAY);
    }

    use crate::backend::memory::MemoryBackend;
    use crate::model::CollectionData;
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Notify;

    /// A memory backend with the switches the daemon tests need.
    struct TestBackend {
        inner: MemoryBackend,
        /// `put_item` stores the item, then holds its answer back until the
        /// test notifies `release` (it notifies `entered` first).
        gated: bool,
        entered: Notify,
        release: Notify,
        /// ACL lines may come from other devices, as Bitwarden's do, and every
        /// refresh brings a new snapshot, as a sync with changes would.
        per_device: Option<dybw_core::crypto::SymmetricKey>,
        /// How many times `unlock`, `lock` and `refresh` ran.
        unlocks: AtomicU64,
        locks: AtomicU64,
        refreshes: AtomicU64,
        /// How many times the changes were asked for.
        views: AtomicU64,
        /// `unlock` and `refresh` do their work, then wait at the gate like a gated `put_item`.
        gated_unlocks: AtomicBool,
        gated_refreshes: AtomicBool,
        /// How many of the next unlocks fail as if the server were unreachable.
        unreachable_unlocks: AtomicU64,
        /// Writes and the ACL trust fail as if the server were unreachable.
        failing_puts: AtomicBool,
        failing_trust: AtomicBool,
        /// Every write is answered with this history question (ADR 0016)
        /// until it comes back with an answer, which is kept in `answered`.
        asks: std::sync::Mutex<Option<HistoryQuestion>>,
        answered: std::sync::Mutex<Vec<(HistoryQuestion, HistoryAnswer)>>,
        /// An answered write is asked again, as one whose copy keeps changing.
        asks_again: AtomicBool,
        /// The question a queued change waits on, and the answers put on it.
        queued: std::sync::Mutex<Option<HistoryQuestion>>,
        queued_answers: std::sync::Mutex<Vec<(String, HistoryQuestion, Option<HistoryAnswer>)>>,
    }

    fn unreachable() -> BackendError {
        BackendError::Unavailable("the server is unreachable".into())
    }

    impl TestBackend {
        fn new(gated: bool, per_device: bool) -> Self {
            TestBackend {
                inner: MemoryBackend::new("pw"),
                gated,
                entered: Notify::new(),
                release: Notify::new(),
                per_device: per_device
                    .then(|| dybw_core::crypto::SymmetricKey::generate(&crate::core_ports::random::OsRandom).unwrap()),
                unlocks: AtomicU64::new(0),
                locks: AtomicU64::new(0),
                refreshes: AtomicU64::new(0),
                views: AtomicU64::new(0),
                gated_unlocks: AtomicBool::new(false),
                gated_refreshes: AtomicBool::new(false),
                unreachable_unlocks: AtomicU64::new(0),
                failing_puts: AtomicBool::new(false),
                failing_trust: AtomicBool::new(false),
                asks: std::sync::Mutex::new(None),
                answered: std::sync::Mutex::new(Vec::new()),
                asks_again: AtomicBool::new(false),
                queued: std::sync::Mutex::new(None),
                queued_answers: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl Backend for TestBackend {
        async fn unlock(&self, password: &str) -> Result<Snapshot, BackendError> {
            self.unlocks.fetch_add(1, Ordering::Relaxed);
            if self.unreachable_unlocks.load(Ordering::Relaxed) > 0 {
                self.unreachable_unlocks.fetch_sub(1, Ordering::Relaxed);
                return Err(unreachable());
            }
            let snap = self.inner.unlock(password).await?;
            if self.gated_unlocks.load(Ordering::Relaxed) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(snap)
        }
        async fn lock(&self) {
            self.locks.fetch_add(1, Ordering::Relaxed);
            self.inner.lock().await;
        }
        async fn refresh(&self) -> Result<Option<Snapshot>, BackendError> {
            self.refreshes.fetch_add(1, Ordering::Relaxed);
            let changed = self.inner.refresh().await?;
            let snap = match self.per_device {
                Some(_) => Some(self.inner.unlock("pw").await?),
                None => changed,
            };
            if self.gated_refreshes.load(Ordering::Relaxed) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(snap)
        }
        async fn view_changes(&self) -> Result<Option<Snapshot>, BackendError> {
            self.views.fetch_add(1, Ordering::Relaxed);
            self.inner.view_changes().await
        }
        async fn create_collection(&self, label: &str) -> Result<CollectionData, BackendError> {
            self.inner.create_collection(label).await
        }
        async fn delete_collection(&self, id: &str, items: &[String]) -> Result<(), BackendError> {
            self.inner.delete_collection(id, items).await
        }
        async fn put_item(&self, item: &ItemData) -> Result<ItemData, BackendError> {
            if self.failing_puts.load(Ordering::Relaxed) {
                return Err(unreachable());
            }
            if let Some(q) = *self.asks.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
                return Err(BackendError::Ask(q));
            }
            let shown = self.inner.put_item(item).await?;
            if self.gated {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(shown)
        }
        async fn put_item_answered(
            &self,
            item: &ItemData,
            answer: (HistoryQuestion, HistoryAnswer),
        ) -> Result<ItemData, BackendError> {
            self.answered.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(answer);
            if self.asks_again.load(Ordering::Relaxed) {
                return Err(BackendError::Ask(answer.0));
            }
            self.inner.put_item(item).await
        }
        async fn queued_question(&self, _id: &str) -> Result<Option<HistoryQuestion>, BackendError> {
            Ok(*self.queued.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
        }
        async fn answer_queued(
            &self,
            id: &str,
            question: HistoryQuestion,
            answer: Option<HistoryAnswer>,
        ) -> Result<(), BackendError> {
            let mut answers = self.queued_answers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            answers.push((id.to_owned(), question, answer));
            Ok(())
        }
        async fn delete_item(&self, item: &ItemData) -> Result<(), BackendError> {
            self.inner.delete_item(item).await
        }
        async fn acl_trust(&self) -> Result<AclTrust, BackendError> {
            if self.failing_trust.load(Ordering::Relaxed) {
                return Err(unreachable());
            }
            let local = self.inner.acl_trust().await?;
            let copy = |k: &dybw_core::crypto::SymmetricKey| {
                dybw_core::crypto::SymmetricKey::from_bytes(&k.to_bytes()).unwrap()
            };
            Ok(self.per_device.as_ref().map(copy).map_or(local, AclTrust::PerDevice))
        }
        async fn describe(&self) -> String {
            self.inner.describe().await
        }
    }

    /// A daemon over a gated test backend that already holds `seed`.
    async fn gated_daemon(seed: Option<ItemData>) -> (Arc<Daemon>, Arc<TestBackend>) {
        let backend = Arc::new(TestBackend::new(true, false));
        if let Some(item) = seed {
            backend.inner.unlock("pw").await.unwrap();
            backend.inner.put_item(&item).await.unwrap();
        }
        let prompter = Prompter::new("false", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), prompter, Config::default());
        d.unlock_with_password("pw").await.unwrap();
        (d, backend)
    }

    /// An item in the login collection that git may use.
    fn stored_item(id: &str) -> ItemData {
        ItemData {
            id: id.into(),
            collection: LOGIN_COLLECTION.into(),
            label: "l".into(),
            attributes: Attributes::from([("k".to_owned(), "v".to_owned())]),
            secret: Zeroizing::new(b"s".to_vec()),
            content_type: "text/plain".into(),
            created: 1,
            modified: 1,
            acl: vec![GIT.into()],
        }
    }

    #[tokio::test]
    async fn lock_during_create_keeps_nothing_in_memory() {
        let (d, backend) = gated_daemon(None).await;
        let new = NewItem {
            label: "l".into(),
            attributes: Attributes::from([("k".to_owned(), "v".to_owned())]),
            secret: Zeroizing::new(b"s".to_vec()),
            content_type: "text/plain".into(),
            replace: false,
        };
        let task = tokio::spawn({
            let d = d.clone();
            async move { d.create_item(LOGIN_COLLECTION, new, "/usr/bin/x").await }
        });
        backend.entered.notified().await;
        d.lock().await;
        backend.release.notify_one();
        assert!(matches!(task.await.unwrap(), Err(SecretError::IsLocked(_))));
        let k = d.keyring.lock().await;
        assert!(k.item_refs().is_empty());
        assert!(!k.is_unlocked());
        drop(k);
        // The backend stored it, so the next unlock shows it.
        d.unlock_with_password("pw").await.unwrap();
        assert_eq!(d.keyring.lock().await.item_refs().len(), 1);
    }

    /// A daemon, still locked, whose backend unlock waits at the gate.
    fn daemon_with_a_gated_unlock() -> (Arc<Daemon>, Arc<TestBackend>, tokio::task::JoinHandle<Result<(), BackendError>>)
    {
        let backend = Arc::new(TestBackend::new(false, false));
        backend.gated_unlocks.store(true, Ordering::Relaxed);
        let prompter = Prompter::new("false", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), prompter, Config::default());
        let unlocking = tokio::spawn({
            let d = d.clone();
            async move { d.unlock_with_password("pw").await }
        });
        (d, backend, unlocking)
    }

    #[tokio::test]
    async fn a_lock_during_an_unlock_reaches_the_backend() {
        // logind's PrepareForSleep while the unlock waits on the server.
        let (d, backend, unlocking) = daemon_with_a_gated_unlock();
        backend.entered.notified().await;
        d.lock().await;
        assert_eq!(backend.locks.load(Ordering::Relaxed), 1, "the backend forgot its keys at once");
        backend.release.notify_one();
        let _ = unlocking.await.unwrap();
    }

    #[tokio::test]
    async fn an_unlock_that_returns_after_a_lock_is_not_loaded() {
        let (d, backend, unlocking) = daemon_with_a_gated_unlock();
        backend.entered.notified().await;
        d.lock().await;
        *d.confirmed.lock().await = Some(foreign_set(GIT));
        let keyring = d.keyring.lock().await;
        backend.release.notify_one();
        while d.confirmed.lock().await.is_some() {
            tokio::task::yield_now().await;
        }
        // A write that ends now opens the set again: the backend is not locked yet.
        *d.confirmed.lock().await = Some(foreign_set(GIT));
        drop(keyring);
        assert!(matches!(unlocking.await.unwrap(), Err(BackendError::Locked)));
        let k = d.keyring.lock().await;
        assert!(!k.is_unlocked());
        assert!(k.item_refs().is_empty());
        drop(k);
        // The backend's own unlock finished after the lock: it is locked again.
        assert_eq!(backend.locks.load(Ordering::Relaxed), 2);
        assert!(matches!(backend.inner.acl_trust().await, Err(BackendError::Locked)));
        assert!(d.confirmed.lock().await.is_none(), "and no set stays open with its key");
    }

    /// A set under a key of its own that confirms `caller`'s line in item "x".
    fn foreign_set(caller: &str) -> ConfirmSet {
        let key = dybw_core::crypto::SymmetricKey::generate(&crate::core_ports::random::OsRandom).unwrap();
        let mut set = ConfirmSet::open(None, key);
        set.set("x", caller, Mark::Confirmed);
        set
    }

    #[tokio::test]
    async fn an_open_set_is_used_without_asking_the_backend() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let (d, backend) = synced_daemon_and_backend(&[GIT], pin.prompter(), state.path()).await;
        // As while the vault is rebuilt: a call to the backend would not get through.
        backend.failing_trust.store(true, Ordering::Relaxed);
        d.authorize(GIT, "x", "read").await.unwrap();
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 1, "confirmed, then remembered");
        // Locked, no decision is made from it, and it goes with its key.
        d.lock().await;
        assert_eq!(err(d.authorize(GIT, "x", "read").await), r#"IsLocked("the item is locked")"#);
        assert!(d.confirmed.lock().await.is_none());
    }

    #[tokio::test]
    async fn an_unlock_never_uses_a_set_from_before_it() {
        // An unlock can overtake the rest of a slow lock, with a new user key.
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(false);
        let d = synced_daemon(&[GIT], pin.prompter(), state.path()).await;
        d.lock().await;
        *d.confirmed.lock().await = Some(foreign_set(GIT));
        d.unlock_with_password("pw").await.unwrap();
        assert!(d.authorize(GIT, "x", "read").await.is_err());
        assert_eq!(pin.confirms(), 1, "asked again under the new key");
    }

    #[tokio::test]
    async fn a_refresh_that_returns_after_a_lock_is_not_loaded() {
        let backend = Arc::new(TestBackend::new(false, true));
        let prompter = Prompter::new("false", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), prompter, Config::default());
        d.unlock_with_password("pw").await.unwrap();
        backend.gated_refreshes.store(true, Ordering::Relaxed);
        let refreshing = tokio::spawn({
            let d = d.clone();
            async move { d.refresh().await }
        });
        backend.entered.notified().await;
        d.lock().await;
        backend.release.notify_one();
        refreshing.await.unwrap();
        assert!(!d.keyring.lock().await.is_unlocked(), "the snapshot read before the lock stays out");
    }

    #[tokio::test]
    async fn a_locked_keyring_leaves_the_changes_to_a_later_pull() {
        let (d, backend) = gated_daemon(None).await;
        d.resync(d.write_gate.lock().await).await;
        assert_eq!(backend.views.load(Ordering::Relaxed), 1);
        // The backend can be unlocked again by now, and would count them as handed out.
        d.lock().await;
        d.resync(d.write_gate.lock().await).await;
        assert_eq!(backend.views.load(Ordering::Relaxed), 1, "not asked for");
    }

    #[tokio::test]
    async fn lock_during_update_drops_the_item() {
        let (d, backend) = gated_daemon(Some(stored_item("x"))).await;
        let task = tokio::spawn({
            let d = d.clone();
            async move { rename(&d, "x", "new").await }
        });
        backend.entered.notified().await;
        d.lock().await;
        backend.release.notify_one();
        assert!(matches!(task.await.unwrap(), Err(SecretError::IsLocked(_))));
        assert!(d.keyring.lock().await.item("x").is_none());
        d.unlock_with_password("pw").await.unwrap();
        assert_eq!(d.keyring.lock().await.item("x").unwrap().label, "new");
    }

    #[tokio::test]
    async fn replace_ignores_derived_attributes() {
        let backend = Arc::new(MemoryBackend::new("pw"));
        backend.unlock("pw").await.unwrap();
        let stored = ItemData {
            id: "x".into(),
            collection: LOGIN_COLLECTION.into(),
            label: "GitHub".into(),
            attributes: Attributes::from([
                ("service".to_owned(), "git".to_owned()),
                ("bwss:id".to_owned(), "x".to_owned()),
                ("bwss:name".to_owned(), "GitHub".to_owned()),
            ]),
            secret: Zeroizing::new(b"old".to_vec()),
            content_type: "text/plain".into(),
            created: 1,
            modified: 1,
            acl: vec!["/usr/bin/git".into()],
        };
        backend.put_item(&stored).await.unwrap();
        let prompter = Prompter::new("false", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), backend, prompter, Config::default());
        d.unlock_with_password("pw").await.unwrap();

        let new = NewItem {
            label: "GitHub token".into(),
            attributes: Attributes::from([("service".to_owned(), "git".to_owned())]),
            secret: Zeroizing::new(b"new".to_vec()),
            content_type: "text/plain".into(),
            replace: true,
        };
        let path = d.create_item(LOGIN_COLLECTION, new, "/usr/bin/git").await.unwrap();
        assert_eq!(path.as_str(), item_path(LOGIN_COLLECTION, "x"));
        let k = d.keyring.lock().await;
        assert_eq!(k.item_refs(), [(LOGIN_COLLECTION.to_owned(), "x".to_owned())]);
        let item = k.item("x").unwrap();
        assert_eq!(&*item.secret, b"new");
        assert_eq!(own_attributes(&item.attributes), Attributes::from([("service".to_owned(), "git".to_owned())]));
    }

    async fn bare_daemon(ids: &[&str]) -> Arc<Daemon> {
        let backend = Arc::new(MemoryBackend::new("pw"));
        backend.unlock("pw").await.unwrap();
        for id in ids {
            let item = ItemData {
                id: (*id).into(),
                collection: LOGIN_COLLECTION.into(),
                label: (*id).into(),
                attributes: Attributes::from([("bwss:id".to_owned(), (*id).to_owned())]),
                secret: Zeroizing::new(format!("old-{id}").into_bytes()),
                content_type: "text/plain".into(),
                created: 1,
                modified: 1,
                acl: vec!["/usr/bin/git".into()],
            };
            backend.put_item(&item).await.unwrap();
        }
        let d = Daemon::new(
            Keyring::new(None, None),
            backend,
            Prompter::new("false", Duration::from_secs(1)),
            Config::default(),
        );
        d.unlock_with_password("pw").await.unwrap();
        d
    }

    fn replacing(attributes: &[(&str, &str)]) -> NewItem {
        NewItem {
            label: "L".into(),
            attributes: attributes.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            secret: Zeroizing::new(b"new".to_vec()),
            content_type: "text/plain".into(),
            replace: true,
        }
    }

    #[tokio::test]
    async fn replace_by_bwss_id_targets_only_that_item() {
        let d = bare_daemon(&["a", "b"]).await;
        let path = d.create_item(LOGIN_COLLECTION, replacing(&[("bwss:id", "b")]), "/usr/bin/git").await.unwrap();
        assert_eq!(path.as_str(), item_path(LOGIN_COLLECTION, "b"));
        let k = d.keyring.lock().await;
        assert_eq!(&*k.item("b").unwrap().secret, b"new");
        assert_eq!(&*k.item("a").unwrap().secret, b"old-a", "never the other attribute-less item");
        assert_eq!(k.item_refs().len(), 2);
    }

    #[tokio::test]
    async fn a_new_item_keeps_no_bwss_attribute_of_the_caller() {
        let d = bare_daemon(&["a"]).await;
        let forged = [("k", "v"), ("bwss:id", "a"), ("bwss:name", "x")];
        let new = NewItem { replace: false, ..replacing(&forged) };
        let path = d.create_item(LOGIN_COLLECTION, new, "/usr/bin/git").await.unwrap();
        let id = path.as_str().rsplit('/').next().unwrap().to_owned();
        assert_ne!(id, "a");
        let k = d.keyring.lock().await;
        let expected = Attributes::from([("k".to_owned(), "v".to_owned()), ("bwss:id".to_owned(), id.clone())]);
        assert_eq!(k.item(&id).unwrap().attributes, expected);
        let (found, _) = k.search(&Attributes::from([("bwss:id".to_owned(), "a".to_owned())]), None);
        assert_eq!(found.len(), 1, "only the item that is a");
        drop(k);

        // The memory backend shows no `bwss:id`, so its new items carry none either.
        let config = Config { backend: crate::config::BackendKind::Memory, ..Config::default() };
        let prompter = Prompter::new("false", Duration::from_secs(1));
        let d = Daemon::new(Keyring::new(None, None), Arc::new(MemoryBackend::new("pw")), prompter, config);
        d.unlock_with_password("pw").await.unwrap();
        let new = NewItem { replace: false, ..replacing(&forged) };
        let path = d.create_item(LOGIN_COLLECTION, new, "/usr/bin/git").await.unwrap();
        let id = path.as_str().rsplit('/').next().unwrap().to_owned();
        let own = Attributes::from([("k".to_owned(), "v".to_owned())]);
        assert_eq!(d.keyring.lock().await.item(&id).unwrap().attributes, own);
    }

    #[tokio::test]
    async fn replace_with_no_attributes_creates_a_new_item() {
        let d = bare_daemon(&["a", "b"]).await;
        d.create_item(LOGIN_COLLECTION, replacing(&[]), "/usr/bin/git").await.unwrap();
        d.create_item(LOGIN_COLLECTION, replacing(&[("bwss:name", "x")]), "/usr/bin/git").await.unwrap();
        let k = d.keyring.lock().await;
        assert_eq!(k.item_refs().len(), 4);
        assert_eq!(&*k.item("a").unwrap().secret, b"old-a");
        assert_eq!(&*k.item("b").unwrap().secret, b"old-b");
    }

    #[tokio::test]
    async fn replace_never_stores_beside_an_item_held_as_a_blob() {
        let dir = tempfile::tempdir().unwrap();
        let mut keyring = Keyring::new(Some(dir.path().join("index.json")), None);
        let item = ItemData {
            id: "x".into(),
            collection: LOGIN_COLLECTION.into(),
            label: "GitHub".into(),
            attributes: Attributes::from([("service".to_owned(), "git".to_owned())]),
            secret: Zeroizing::new(b"old".to_vec()),
            content_type: "text/plain".into(),
            created: 1,
            modified: 1,
            acl: vec![],
        };
        keyring.load(Snapshot {
            items: vec![item],
            ciphers: [("x".to_owned(), "c1".to_owned())].into(),
            ..Default::default()
        });
        keyring.lock();
        keyring.load(Snapshot { held: ["c1".to_owned()].into(), ..Default::default() });
        let backend = Arc::new(MemoryBackend::new("pw"));
        backend.unlock("pw").await.unwrap();
        let d =
            Daemon::new(keyring, backend.clone(), Prompter::new("false", Duration::from_secs(1)), Config::default());

        let new = |replace| NewItem {
            label: "GitHub token".into(),
            attributes: Attributes::from([("service".to_owned(), "git".to_owned())]),
            secret: Zeroizing::new(b"new".to_vec()),
            content_type: "text/plain".into(),
            replace,
        };
        let e = d.create_item(LOGIN_COLLECTION, new(true), "/usr/bin/git").await.unwrap_err();
        assert!(matches!(&e, SecretError::Failed(m) if m.contains("cannot be read now")), "{e:?}");
        assert!(backend.refresh().await.unwrap().is_none_or(|s| s.items.is_empty()), "nothing was stored");
        assert_eq!(d.keyring.lock().await.item_refs().len(), 1);
    }

    #[test]
    fn decision_table() {
        use CallerKind::{App, Interpreter, Unknown};
        for line in [Line::Absent, Line::Confirmed, Line::Denied, Line::Unconfirmed] {
            assert_eq!(decide(Unknown, line), Decision::Ask { always: false }, "{line:?}");
            assert_eq!(decide(Interpreter, line), Decision::Ask { always: false }, "{line:?}");
        }
        assert_eq!(decide(App, Line::Absent), Decision::Ask { always: true });
        assert_eq!(decide(App, Line::Confirmed), Decision::Allow);
        assert_eq!(decide(App, Line::Denied), Decision::Deny);
        assert_eq!(decide(App, Line::Unconfirmed), Decision::ConfirmLine);
        // A script file is an application of its own.
        for line in [Line::Absent, Line::Confirmed, Line::Denied, Line::Unconfirmed] {
            assert_eq!(decide(CallerKind::Script, line), decide(App, line), "{line:?}");
        }
    }

    #[test]
    fn prompts_say_why_always_is_missing() {
        assert!(ask_text("/usr/bin/git", "read", "l", CallerKind::App).ends_with("\"l\""));
        assert!(ask_text("/usr/bin/python3", "read", "l", CallerKind::Interpreter).contains("runs scripts"));
        assert!(ask_text(crate::acl::UNKNOWN, "read", "l", CallerKind::Unknown).contains("cannot tell which"));
        assert!(
            confirm_line_text("/usr/bin/git", "read", "l")
                .starts_with("Allow /usr/bin/git, granted on another device?")
        );
    }

    #[test]
    fn a_right_to_left_override_cannot_reorder_a_prompt() {
        // Shown raw, U+202E would display "/home/u/bin/hs.gpj" as ".../jpg.sh".
        let caller = "/home/u/bin/\u{202e}hs.gpj";
        let label = "\u{202e}knab\u{2069} token\nfake line";
        for text in [ask_text(caller, "read", label, CallerKind::App), confirm_line_text(caller, "read", label)] {
            assert!(text.contains("/home/u/bin/\u{fffd}hs.gpj"), "{text:?}");
            assert!(text.contains("\"\u{fffd}knab\u{fffd} token\u{fffd}fake line\""), "{text:?}");
            assert!(!text.chars().any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')));
        }
    }

    #[test]
    fn a_caller_path_cannot_add_lines_or_escapes_to_a_prompt() {
        let evil = "/tmp/x\n\nThis is bwss: \u{1b}[1mallow it\r\u{85}\t";
        let shown = "/tmp/x\u{fffd}\u{fffd}This is bwss: \u{fffd}[1mallow it\u{fffd}\u{fffd}\u{fffd}";
        let ask = ask_text(evil, "read", "l", CallerKind::App);
        assert_eq!(ask, format!("{shown}\n\nwants to read the keyring item\n\n\"l\""));
        let line = confirm_line_text(evil, "read", "l");
        assert!(line.starts_with(&format!("Allow {shown}, granted on another device?\n\n")), "{line:?}");
        // A control character makes the caller unknown, shown as it came.
        let script = "/usr/bin/python3//tmp/a\nb.py";
        let text = ask_text(script, "read", "l", crate::acl::kind(script));
        assert!(text.starts_with("/usr/bin/python3//tmp/a\u{fffd}b.py\n\nwants"), "{text:?}");
    }

    /// A pinentry that answers every CONFIRM with `confirm` ("OK" or a
    /// cancel) and logs the commands it gets.
    struct ScriptedPinentry {
        dir: tempfile::TempDir,
    }

    impl ScriptedPinentry {
        fn new(allow: bool) -> Self {
            let answer = if allow { "OK" } else { "ERR 83886179 Operation cancelled" };
            Self::with_body(&format!(
                "echo OK\nwhile IFS= read -r l; do\n  printf '%s\\n' \"$l\" >> \"$0.log\"\n  case \"$l\" in\n    CONFIRM*) echo '{answer}' ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n"
            ))
        }

        /// A pinentry that answers every CONFIRM with `reply`.
        fn answering_confirm(reply: &str) -> Self {
            Self::with_body(&format!(
                "echo OK\nwhile IFS= read -r l; do\n  case \"$l\" in\n    CONFIRM*) echo '{reply}' ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n"
            ))
        }

        /// A pinentry that logs what it gets and answers every GETPIN with
        /// the shell commands `getpin` (e.g. `echo 'D pw'; echo OK`).
        fn answering_getpin(getpin: &str) -> Self {
            Self::with_body(&format!(
                "echo OK\nwhile IFS= read -r l; do\n  printf '%s\\n' \"$l\" >> \"$0.log\"\n  case \"$l\" in\n    GETPIN*) {getpin} ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n"
            ))
        }

        /// A pinentry whose first CONFIRM waits for the test: it makes the file
        /// `$0.entered` (see `entered`) and then answers once the test
        /// writes to the FIFO `$0.release` (see `release`). Every CONFIRM
        /// is answered OK.
        fn with_gated_confirm() -> Self {
            let pin = Self::with_body(
                "echo OK\ngated=1\nwhile IFS= read -r l; do\n  case \"$l\" in\n    CONFIRM*)\n      if [ -n \"$gated\" ]; then gated=; echo in > \"$0.entered\"; read -r go < \"$0.release\"; fi\n      echo OK ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n",
            );
            let fifo = pin.dir.path().join("pinentry.release");
            assert!(std::process::Command::new("mkfifo").arg(fifo).status().unwrap().success());
            pin
        }

        /// Waits until the gated pinentry shows its first CONFIRM. It polls, as
        /// a thread blocked on a FIFO would hang a test whose prompt never comes.
        async fn entered(&self) {
            let marker = self.dir.path().join("pinentry.entered");
            while std::fs::remove_file(&marker).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// Lets the gated pinentry answer its first CONFIRM.
        async fn release(&self) {
            let fifo = self.dir.path().join("pinentry.release");
            tokio::task::spawn_blocking(move || std::fs::write(fifo, "go\n")).await.unwrap().unwrap();
        }

        /// A pinentry running the shell `body`; `$0.log` is its log.
        fn with_body(body: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pinentry");
            std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            ScriptedPinentry { dir }
        }

        fn prompter(&self) -> Prompter {
            self.prompter_with_timeout(Duration::from_secs(10))
        }

        fn prompter_with_timeout(&self, timeout: Duration) -> Prompter {
            Prompter::new(self.dir.path().join("pinentry").to_string_lossy(), timeout)
        }

        fn log(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.path().join("pinentry.log"))
                .map(|t| t.lines().map(str::to_owned).collect())
                .unwrap_or_default()
        }

        fn confirms(&self) -> usize {
            self.count("CONFIRM")
        }

        /// How many logged lines start with `prefix`.
        fn count(&self, prefix: &str) -> usize {
            self.log().iter().filter(|l| l.starts_with(prefix)).count()
        }
    }

    const GIT: &str = "/usr/bin/git";

    /// A daemon over a synced backend holding `stored_item("x")` with `acl`,
    /// keeping its confirmations in `state`.
    async fn synced_daemon(acl: &[&str], prompter: Prompter, state: &std::path::Path) -> Arc<Daemon> {
        synced_daemon_and_backend(acl, prompter, state).await.0
    }

    async fn synced_daemon_and_backend(
        acl: &[&str],
        prompter: Prompter,
        state: &std::path::Path,
    ) -> (Arc<Daemon>, Arc<TestBackend>) {
        let backend = Arc::new(TestBackend::new(false, true));
        backend.inner.unlock("pw").await.unwrap();
        let mut item = stored_item("x");
        item.acl = acl.iter().map(|s| (*s).to_owned()).collect();
        backend.inner.put_item(&item).await.unwrap();
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), prompter, Config::default());
        d.set_acl_state_path(state.join("acl-confirmed"));
        d.unlock_with_password("pw").await.unwrap();
        (d, backend)
    }

    /// `synced_daemon_and_backend` with a confirmed line for git.
    async fn daemon_that_knows_git(prompter: Prompter, state: &std::path::Path) -> (Arc<Daemon>, Arc<TestBackend>) {
        let (d, backend) = synced_daemon_and_backend(&[GIT], prompter, state).await;
        d.remember("x", GIT, Mark::Confirmed).await;
        (d, backend)
    }

    #[tokio::test]
    async fn a_live_write_back_asks_through_pinentry() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let (d, backend) = daemon_that_knows_git(pin.prompter(), state.path()).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::EvictsForeign);
        d.update_item("x", (GIT, "change"), |i| i.secret = Zeroizing::new(b"new".to_vec())).await.unwrap();
        let answered = backend.answered.lock().unwrap().clone();
        assert_eq!(answered, [(HistoryQuestion::EvictsForeign, HistoryAnswer::WriteToLogin)]);
        assert_eq!(&*d.keyring.lock().await.item("x").unwrap().secret, b"new");
        let log = pin.log();
        let desc = log.iter().find(|l| l.starts_with("SETDESC")).cloned().unwrap_or_default();
        assert!(desc.contains("\"l\"") && desc.contains("oldest password in its history"), "{desc}");
        assert!(desc.contains("would be lost"), "{desc}");
        for line in ["SETOK Write to the login", "SETNOTOK Keep the app's value separate", "SETCANCEL Cancel"] {
            assert!(log.iter().any(|l| l == line), "{line}: {log:?}");
        }

        // Cancel: nothing is written, and the app is told.
        let pin = ScriptedPinentry::new(false);
        let state = tempfile::tempdir().unwrap();
        let (d, backend) = daemon_that_knows_git(pin.prompter(), state.path()).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::FirstWriteBack);
        let err =
            d.update_item("x", (GIT, "change"), |i| i.secret = Zeroizing::new(b"new".to_vec())).await.unwrap_err();
        assert!(err.to_string().contains("cancelled: nothing was written"), "{err}");
        assert!(backend.answered.lock().unwrap().is_empty());
        assert_eq!(&*d.keyring.lock().await.item("x").unwrap().secret, b"s");
        let desc = pin.log().into_iter().find(|l| l.starts_with("SETDESC")).unwrap_or_default();
        assert!(desc.contains("first change from this device"), "{desc}");

        // A prompt that cannot be put writes nothing either.
        let state = tempfile::tempdir().unwrap();
        let none = Prompter::new("/nonexistent/bwss-pinentry", Duration::from_secs(1));
        let (d, backend) = daemon_that_knows_git(none, state.path()).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::FirstWriteBack);
        let err =
            d.update_item("x", (GIT, "change"), |i| i.secret = Zeroizing::new(b"new".to_vec())).await.unwrap_err();
        assert!(err.to_string().contains("could not be asked"), "{err}");

        // A write that keeps meeting questions is given up after two answers.
        let pin = ScriptedPinentry::new(true);
        let state = tempfile::tempdir().unwrap();
        let (d, backend) = daemon_that_knows_git(pin.prompter(), state.path()).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::FirstWriteBack);
        backend.asks_again.store(true, Ordering::Relaxed);
        let err =
            d.update_item("x", (GIT, "change"), |i| i.secret = Zeroizing::new(b"new".to_vec())).await.unwrap_err();
        assert!(err.to_string().contains("keeps changing elsewhere"), "{err}");
        assert_eq!(backend.answered.lock().unwrap().len(), 2, "each answer was sent");
        assert_eq!(pin.confirms(), 2);
    }

    #[tokio::test]
    async fn a_queued_answer_needs_the_users_consent_in_the_pinentry() {
        let evicts = HistoryQuestion::EvictsForeign;
        let daemon = |prompter: Prompter| async move {
            let state = tempfile::tempdir().unwrap();
            let (d, backend) = synced_daemon_and_backend(&[], prompter, state.path()).await;
            *backend.queued.lock().unwrap() = Some(evicts);
            (d, backend, state)
        };
        let answers = |b: &TestBackend| b.queued_answers.lock().unwrap().clone();

        // Confirmed with the same answer, to the question a live write asks.
        let pin = ScriptedPinentry::new(true);
        let (d, backend, _s) = daemon(pin.prompter()).await;
        let done = d.answer_queued("x", "login").await.unwrap();
        assert_eq!(done, "answered evicts-foreign-history for x: login");
        assert_eq!(answers(&backend), [("x".to_owned(), evicts, Some(HistoryAnswer::WriteToLogin))]);
        let desc = pin.log().into_iter().find(|l| l.starts_with("SETDESC")).unwrap_or_default();
        assert!(desc.contains("\"l\"") && desc.contains("oldest password in its history"), "{desc}");
        // Cancel writes nothing: no prompt.
        d.answer_queued("x", "cancel").await.unwrap();
        assert_eq!(answers(&backend).last(), Some(&("x".to_owned(), evicts, None)));
        assert_eq!(pin.confirms(), 1);

        // Cancelled, or another answer, at the pinentry: nothing is put, the change stays queued.
        for (pin, asked) in [
            (ScriptedPinentry::new(false), "login"),
            (ScriptedPinentry::answering_confirm("ERR 83886194 Not confirmed"), "login"),
            (ScriptedPinentry::new(true), "separate"),
        ] {
            let (d, backend, _s) = daemon(pin.prompter()).await;
            let err = d.answer_queued("x", asked).await.unwrap_err().to_string();
            assert!(err.contains("not confirmed in the pinentry; the change stays queued"), "{err}");
            assert!(answers(&backend).is_empty());
        }
        let notok = ScriptedPinentry::answering_confirm("ERR 83886194 Not confirmed");
        let (d, backend, _s) = daemon(notok.prompter()).await;
        d.answer_queued("x", "separate").await.unwrap();
        assert_eq!(answers(&backend), [("x".to_owned(), evicts, Some(HistoryAnswer::KeepSeparate))]);

        // A pinentry that cannot ask, an unknown answer, no question: nothing is put.
        let (d, backend, _s) = daemon(Prompter::new("/nonexistent/bwss-pinentry", Duration::from_secs(1))).await;
        let err = d.answer_queued("x", "login").await.unwrap_err().to_string();
        assert!(err.contains("the pinentry could not ask"), "{err}");
        assert!(d.answer_queued("x", "maybe").await.unwrap_err().to_string().contains("unknown answer"));
        *backend.queued.lock().unwrap() = None;
        let err = d.answer_queued("x", "cancel").await.unwrap_err().to_string();
        assert!(err.contains("no queued change of x waits"), "{err}");
        assert!(answers(&backend).is_empty());
    }

    #[tokio::test]
    async fn a_synced_line_is_confirmed_once_per_device() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let d = synced_daemon(&[GIT], pin.prompter(), state.path()).await;
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 1, "exactly one question, with no 'Always allow' step");
        assert!(pin.log().iter().any(|l| l.contains("granted on another device")), "{:?}", pin.log());
        assert!(!pin.log().iter().any(|l| l.contains("Always allow")));
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 1, "confirmed lines are not asked about again");
        assert!(state.path().join("acl-confirmed").exists());
        // Locking drops the set with its key; it comes back from the file.
        d.lock().await;
        assert!(d.confirmed.lock().await.is_none(), "the set goes with the key");
        d.unlock_with_password("pw").await.unwrap();
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 1);
    }

    /// The test backend's stored copy of item "x" with its ACL set to `acl`.
    async fn set_stored_acl(d: &Daemon, acl: &[&str]) {
        let mut item = d.keyring.lock().await.item("x").cloned().unwrap();
        item.acl = acl.iter().map(|s| (*s).to_owned()).collect();
        d.backend.put_item(&item).await.unwrap();
    }

    #[tokio::test]
    async fn a_line_removed_and_added_back_elsewhere_is_asked_about_again() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let d = synced_daemon(&[GIT], pin.prompter(), state.path()).await;
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 1);
        // Another device revokes the grant, then someone adds it back; git
        // makes no call in between.
        set_stored_acl(&d, &[]).await;
        d.refresh().await;
        set_stored_acl(&d, &[GIT]).await;
        d.refresh().await;
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 2, "the re-added line is a new line");
    }

    #[tokio::test]
    async fn a_failed_prompt_denies_without_recording_a_denial() {
        let state = tempfile::tempdir().unwrap();
        let exits = ScriptedPinentry::with_body("exit 3\n");
        let hangs = ScriptedPinentry::with_body("echo OK\nsleep 30\n");
        // pinentry-curses without a terminal: it starts, then cannot ask.
        let no_tty = ScriptedPinentry::answering_confirm("ERR 83918950 Inappropriate ioctl for device");
        for prompter in [
            Prompter::new("/nonexistent/bwss-pinentry", Duration::from_secs(5)),
            exits.prompter(),
            hangs.prompter_with_timeout(Duration::from_millis(300)),
            no_tty.prompter(),
        ] {
            let d = synced_daemon(&[GIT], prompter, state.path()).await;
            assert!(matches!(d.authorize(GIT, "x", "read").await, Err(SecretError::AccessDenied(_))));
            let mark = d.confirmed.lock().await.as_ref().map(|s| s.mark("x", GIT));
            assert_eq!(mark, Some(Mark::None), "only the user's own Deny is remembered");
        }
    }

    #[tokio::test]
    async fn not_confirmed_is_a_users_deny() {
        // GPG_ERR_NOT_CONFIRMED: the user pressed the "no" button.
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::answering_confirm("ERR 83886194 Not confirmed");
        let d = synced_daemon(&[GIT], pin.prompter(), state.path()).await;
        assert!(d.authorize(GIT, "x", "read").await.is_err());
        let mark = d.confirmed.lock().await.as_ref().map(|s| s.mark("x", GIT));
        assert_eq!(mark, Some(Mark::Denied));
    }

    #[tokio::test]
    async fn a_script_file_gets_always_allow_and_its_own_line() {
        let state = tempfile::tempdir().unwrap();
        let script = "/usr/bin/python3//home/u/bin/backup.py";
        let pin = ScriptedPinentry::new(true);
        let d = synced_daemon(&[], pin.prompter(), state.path()).await;
        d.authorize(script, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 2, "allow, then remember");
        assert!(pin.log().iter().any(|l| l == "SETOK Always allow"));
        let log = pin.log();
        assert!(log.iter().any(|l| l.contains("/usr/bin/python3 running /home/u/bin/backup.py")), "{log:?}");
        assert_eq!(d.keyring.lock().await.item("x").unwrap().acl, [script]);
        d.authorize(script, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 2);
        // Another script of the same interpreter is someone else.
        d.authorize("/usr/bin/python3//home/u/bin/other.py", "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 4);
    }

    #[tokio::test]
    async fn a_denied_synced_line_stays_denied_without_asking_until_it_changes() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(false);
        let d = synced_daemon(&[GIT], pin.prompter(), state.path()).await;
        assert!(matches!(d.authorize(GIT, "x", "read").await, Err(SecretError::AccessDenied(_))));
        assert_eq!(pin.confirms(), 1);
        assert!(matches!(d.authorize(GIT, "x", "read").await, Err(SecretError::AccessDenied(_))));
        assert_eq!(pin.confirms(), 1, "a remembered denial asks nothing");

        // The line goes away: git is an ordinary unlisted caller again.
        let mut item = d.keyring.lock().await.item("x").cloned().unwrap();
        item.acl.clear();
        d.keyring.lock().await.upsert(item.clone());
        assert!(d.authorize(GIT, "x", "read").await.is_err());
        assert_eq!(pin.confirms(), 2);
        // When it comes back, it is a new line to confirm.
        item.acl.push(GIT.into());
        d.keyring.lock().await.upsert(item);
        assert!(d.authorize(GIT, "x", "read").await.is_err());
        assert_eq!(pin.confirms(), 3);
        assert!(pin.log().last().is_some_and(|l| l.starts_with("BYE")));
        assert!(pin.log().iter().filter(|l| l.contains("granted on another device")).count() == 2);
    }

    #[tokio::test]
    async fn interpreters_and_unknown_callers_are_asked_every_time() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let python = "/usr/bin/python3.13";
        let d = synced_daemon(&[python, crate::acl::UNKNOWN], pin.prompter(), state.path()).await;
        for caller in [python, crate::acl::UNKNOWN] {
            let before = pin.confirms();
            d.authorize(caller, "x", "read").await.unwrap();
            d.authorize(caller, "x", "read").await.unwrap();
            assert_eq!(pin.confirms(), before + 2, "{caller}: a line in the item never counts");
        }
        assert!(!pin.log().iter().any(|l| l.contains("Always allow")), "{:?}", pin.log());
        assert!(pin.log().iter().any(|l| l.contains("runs scripts")));
        assert!(pin.log().iter().any(|l| l.contains("cannot tell which application")));
        let acl = d.keyring.lock().await.item("x").unwrap().acl.clone();
        assert_eq!(acl, [python, crate::acl::UNKNOWN], "nothing was added");
    }

    #[tokio::test]
    async fn always_allow_lists_and_confirms_the_app_here() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let d = synced_daemon(&[], pin.prompter(), state.path()).await;
        assert!(d.authorize(GIT, "x", "read").await.unwrap(), "the user said yes");
        assert_eq!(pin.confirms(), 2, "allow, then remember");
        assert!(pin.log().iter().any(|l| l == "SETOK Always allow"));
        assert_eq!(d.keyring.lock().await.item("x").unwrap().acl, [GIT]);
        assert!(!d.authorize(GIT, "x", "read").await.unwrap(), "the line did");
        assert_eq!(pin.confirms(), 2, "granted on this device: no question");
    }

    #[tokio::test]
    async fn the_creator_is_confirmed_unless_it_is_an_interpreter() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(false);
        let d = synced_daemon(&[], pin.prompter(), state.path()).await;
        let new = |label: &str| NewItem {
            label: label.into(),
            attributes: Attributes::from([("app".to_owned(), label.to_owned())]),
            secret: Zeroizing::new(b"s".to_vec()),
            content_type: "text/plain".into(),
            replace: false,
        };
        let git_path = d.create_item(LOGIN_COLLECTION, new("git"), GIT).await.unwrap();
        let (_, git_id) = parse_path(git_path.as_str()).unwrap();
        d.authorize(GIT, &git_id.unwrap(), "read").await.unwrap();
        assert_eq!(pin.confirms(), 0, "the creator needs no question");

        let script = "/usr/bin/python3//home/u/tool.py";
        let script_path = d.create_item(LOGIN_COLLECTION, new("script"), script).await.unwrap();
        let script_id = parse_path(script_path.as_str()).unwrap().1.unwrap();
        assert_eq!(d.keyring.lock().await.item(&script_id).unwrap().acl, [script]);
        d.authorize(script, &script_id, "read").await.unwrap();
        assert_eq!(pin.confirms(), 0, "a script file is recorded as the creator");

        let py_path = d.create_item(LOGIN_COLLECTION, new("py"), "/usr/bin/python3").await.unwrap();
        let py_id = parse_path(py_path.as_str()).unwrap().1.unwrap();
        assert!(d.keyring.lock().await.item(&py_id).unwrap().acl.is_empty());
        assert!(d.authorize("/usr/bin/python3", &py_id, "read").await.is_err());
        assert_eq!(pin.confirms(), 1);
    }

    #[tokio::test]
    async fn without_acl_checks_nothing_is_asked() {
        let backend = Arc::new(MemoryBackend::new("pw"));
        let pin = ScriptedPinentry::new(false);
        let config = Config { acl: AclMode::Off, ..Config::default() };
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), pin.prompter(), config);
        d.unlock_with_password("pw").await.unwrap();
        backend.put_item(&stored_item("x")).await.unwrap();
        d.keyring.lock().await.upsert(stored_item("x"));
        d.authorize(crate::acl::UNKNOWN, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 0);
    }

    #[test]
    fn backend_errors_map_to_secret_service_errors() {
        let mapped = |e: BackendError| format!("{:?}", SecretError::from(e));
        let conflict = BackendError::Conflict("the secret was changed elsewhere".into());
        assert_eq!(mapped(conflict), r#"Failed("the secret was changed elsewhere; try again")"#);
        assert_eq!(mapped(BackendError::Rejected("no".into())), r#"Failed("no")"#);
        assert_eq!(mapped(BackendError::Locked), r#"IsLocked("the keyring is locked")"#);
    }

    /// Renames an item through `update_item`, always with the same closure.
    async fn rename(d: &Arc<Daemon>, id: &str, label: &str) -> SResult<()> {
        let label = label.to_owned();
        d.update_item(id, (GIT, "change"), move |i| i.label.clone_from(&label)).await
    }

    /// An unlocked daemon over `backend` (memory, no ACL lines from elsewhere).
    async fn daemon_over(backend: &Arc<TestBackend>, prompter: Prompter, config: Config) -> Arc<Daemon> {
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), prompter, config);
        d.unlock_with_password("pw").await.unwrap();
        d
    }

    fn new_item(label: &str, replace: bool) -> NewItem {
        NewItem {
            label: label.into(),
            attributes: Attributes::from([("k".to_owned(), "v".to_owned())]),
            secret: Zeroizing::new(b"new".to_vec()),
            content_type: "text/plain".into(),
            replace,
        }
    }

    /// What the backend has stored for item `id`.
    async fn stored(backend: &TestBackend, id: &str) -> Option<ItemData> {
        backend.inner.unlock("pw").await.unwrap().items.into_iter().find(|i| i.id == id)
    }

    fn err<T: std::fmt::Debug>(r: SResult<T>) -> String {
        format!("{:?}", r.unwrap_err())
    }

    #[tokio::test]
    async fn an_interactive_unlock_gives_up_after_three_wrong_passwords() {
        let pin = ScriptedPinentry::answering_getpin("echo 'D wrong'; echo OK");
        let backend = Arc::new(TestBackend::new(false, false));
        let config = Config { backend: crate::config::BackendKind::Memory, ..Config::default() };
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), pin.prompter(), config);
        assert!(!d.unlock_interactive().await);
        assert!(!d.keyring.lock().await.is_unlocked());
        assert_eq!(backend.unlocks.load(Ordering::Relaxed), 3);
        assert_eq!(pin.count("GETPIN"), 3);
        assert_eq!(pin.count("SETDESC An application wants to use your keyring."), 3, "{:?}", pin.log());
        // Each retry says why; the last failure is not shown in a fourth dialog.
        assert_eq!(pin.count("SETERROR Wrong password, try again."), 2);
        assert_eq!(pin.count("SETERROR"), 2);
    }

    #[tokio::test]
    async fn an_interactive_unlock_shows_a_backend_failure_and_asks_again() {
        let pin = ScriptedPinentry::answering_getpin("echo 'D pw'; echo OK");
        let backend = Arc::new(TestBackend::new(false, false));
        backend.unreachable_unlocks.store(1, Ordering::Relaxed);
        let config = Config { email: "me@example.com".into(), ..Config::default() };
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), pin.prompter(), config);
        assert!(d.unlock_interactive().await);
        assert!(d.keyring.lock().await.is_unlocked());
        assert_eq!(pin.count("GETPIN"), 2);
        assert_eq!(
            pin.log().iter().filter(|l| l.ends_with("Bitwarden master password for me@example.com.")).count(),
            2
        );
        assert_eq!(pin.count("SETERROR"), 1);
        assert_eq!(pin.count("SETERROR the server is unreachable"), 1, "{:?}", pin.log());
    }

    #[tokio::test]
    async fn a_cancelled_password_dialog_leaves_the_keyring_locked() {
        let pin = ScriptedPinentry::answering_getpin("echo 'ERR 83886179 Operation cancelled'");
        let backend = Arc::new(TestBackend::new(false, false));
        let d = Daemon::new(Keyring::new(None, None), backend.clone(), pin.prompter(), Config::default());
        assert!(!d.unlock_interactive().await);
        assert_eq!(pin.count("GETPIN"), 1, "no second dialog after a cancel");
        assert_eq!(backend.unlocks.load(Ordering::Relaxed), 0, "no password was tried");
        assert!(!d.keyring.lock().await.is_unlocked());
    }

    #[tokio::test]
    async fn refresh_pulls_only_while_unlocked_and_keeps_the_keyring_when_it_fails() {
        let state = tempfile::tempdir().unwrap();
        let (d, backend) =
            synced_daemon_and_backend(&[], Prompter::new("false", Duration::from_secs(1)), state.path()).await;
        // A change made elsewhere shows after a refresh.
        let mut item = stored_item("x");
        item.label = "renamed elsewhere".into();
        backend.inner.put_item(&item).await.unwrap();
        d.refresh().await;
        assert_eq!(d.keyring.lock().await.item("x").unwrap().label, "renamed elsewhere");
        // The server cannot be reached: the keyring keeps what it has.
        backend.inner.lock().await;
        d.refresh().await;
        assert_eq!(backend.refreshes.load(Ordering::Relaxed), 2);
        assert_eq!(d.keyring.lock().await.item("x").unwrap().label, "renamed elsewhere");
        // Locked, nothing is pulled.
        d.lock().await;
        d.refresh().await;
        assert_eq!(backend.refreshes.load(Ordering::Relaxed), 2, "the backend was not asked");
        assert!(!d.keyring.lock().await.is_unlocked());
    }

    #[tokio::test]
    async fn a_refresh_without_changes_keeps_the_keyring() {
        let (d, backend) = gated_daemon(Some(stored_item("x"))).await;
        let mut item = stored_item("x");
        item.label = "not pulled".into();
        backend.inner.put_item(&item).await.unwrap();
        d.refresh().await;
        assert_eq!(backend.refreshes.load(Ordering::Relaxed), 1);
        assert_eq!(d.keyring.lock().await.item("x").unwrap().label, "l", "the backend reported no change");
    }

    #[tokio::test]
    async fn access_to_an_unknown_item_is_refused_as_locked() {
        let (d, _backend) = gated_daemon(None).await;
        assert_eq!(err(d.authorize(GIT, "nope", "read").await), r#"IsLocked("the item is locked")"#);
    }

    #[tokio::test]
    async fn decisions_about_removed_lines_survive_a_failed_prune_until_the_next_refresh() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let (d, backend) = synced_daemon_and_backend(&[GIT], pin.prompter(), state.path()).await;
        d.authorize(GIT, "x", "read").await.unwrap();
        // Another device takes the line out while this one is locked, and the
        // decisions cannot be opened at the unlock.
        set_stored_acl(&d, &[]).await;
        d.lock().await;
        backend.failing_trust.store(true, Ordering::Relaxed);
        d.unlock_with_password("pw").await.unwrap();
        assert!(d.keyring.lock().await.item("x").unwrap().acl.is_empty(), "the item itself is current");
        assert!(d.confirmed.lock().await.is_none(), "not pruned");
        backend.failing_trust.store(false, Ordering::Relaxed);
        d.refresh().await;
        let mark = d.confirmed.lock().await.as_ref().map(|s| s.mark("x", GIT));
        assert_eq!(mark, Some(Mark::None), "pruned once it can be");
    }

    #[tokio::test]
    async fn always_allow_still_grants_access_when_the_rule_cannot_be_saved() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let (d, backend) = synced_daemon_and_backend(&[], pin.prompter(), state.path()).await;
        backend.failing_puts.store(true, Ordering::Relaxed);
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 2, "allow, then remember");
        assert_eq!(d.keyring.lock().await.item("x").unwrap().acl, [GIT], "listed here");
        assert!(stored(&backend, "x").await.unwrap().acl.is_empty(), "but not saved");
        let mark = d.confirmed.lock().await.as_ref().map(|s| s.mark("x", GIT));
        assert_eq!(mark, Some(Mark::Confirmed));
    }

    #[tokio::test]
    async fn an_item_is_created_only_in_an_unlocked_collection_that_exists() {
        let backend = Arc::new(TestBackend::new(false, false));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        assert_eq!(
            err(d.create_item("nope", new_item("a", false), GIT).await),
            r#"NoSuchObject("no collection nope")"#
        );
        d.lock().await;
        let locked = d.create_item(LOGIN_COLLECTION, new_item("a", false), GIT).await;
        assert_eq!(err(locked), r#"IsLocked("the collection is locked")"#);
        assert_eq!(backend.describe().await, "memory backend, 0 item(s)");
    }

    #[tokio::test]
    async fn session_items_stay_in_memory() {
        let backend = Arc::new(TestBackend::new(false, false));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        let path = d.create_item(SESSION_COLLECTION, new_item("a", false), GIT).await.unwrap();
        let (_, id) = parse_path(path.as_str()).unwrap();
        let id = id.unwrap();
        rename(&d, &id, "renamed").await.unwrap();
        assert_eq!(d.keyring.lock().await.item(&id).unwrap().label, "renamed");
        assert_eq!(backend.describe().await, "memory backend, 0 item(s)", "never written to the backend");
        // A lock keeps it; a delete drops it.
        d.lock().await;
        assert!(d.keyring.lock().await.item(&id).is_some());
        d.delete_item(&id, GIT).await.unwrap();
        assert!(d.keyring.lock().await.item(&id).is_none());
    }

    #[tokio::test]
    async fn items_are_changed_and_deleted_in_the_backend() {
        let backend = Arc::new(TestBackend::new(false, false));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        let path = d.create_item(LOGIN_COLLECTION, new_item("a", false), GIT).await.unwrap();
        let id = parse_path(path.as_str()).unwrap().1.unwrap();
        rename(&d, &id, "renamed").await.unwrap();
        assert_eq!(stored(&backend, &id).await.unwrap().label, "renamed");
        assert_eq!(d.keyring.lock().await.item(&id).unwrap().label, "renamed");
        d.delete_item(&id, GIT).await.unwrap();
        assert_eq!(backend.describe().await, "memory backend, 0 item(s)");
        assert!(d.keyring.lock().await.item(&id).is_none());
        // Gone (or locked) items cannot be changed or deleted.
        assert_eq!(err(rename(&d, &id, "again").await), r#"IsLocked("the item is locked")"#);
        assert_eq!(err(d.delete_item(&id, GIT).await), r#"IsLocked("the item is locked")"#);
    }

    #[tokio::test]
    async fn collections_are_created_and_deleted_while_unlocked_except_the_built_in_ones() {
        let backend = Arc::new(TestBackend::new(false, false));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        let path = d.create_collection("Work").await.unwrap();
        assert_eq!(path.as_str(), collection_path("work"));
        assert_eq!(d.keyring.lock().await.collection("work").unwrap().label, "Work");
        let item = d.create_item("work", new_item("vpn", false), GIT).await.unwrap();
        let id = parse_path(item.as_str()).unwrap().1.unwrap();
        for built_in in [LOGIN_COLLECTION, SESSION_COLLECTION] {
            let refused = d.delete_collection(built_in, GIT).await;
            assert_eq!(err(refused), r#"NotSupported("built-in collections cannot be deleted")"#);
        }
        // An item only the backend knows of was not authorized: it keeps the collection.
        let unknown = ItemData { collection: "work".into(), ..stored_item("unknown") };
        backend.inner.put_item(&unknown).await.unwrap();
        let changed = d.delete_collection("work", GIT).await;
        assert_eq!(err(changed), r#"Failed("the collection changed meanwhile; try again")"#);
        assert!(d.keyring.lock().await.collection("work").is_some());
        backend.inner.delete_item(&unknown).await.unwrap();
        d.delete_collection("work", GIT).await.unwrap();
        let k = d.keyring.lock().await;
        assert!(k.collection("work").is_none() && k.item(&id).is_none());
        drop(k);
        assert_eq!(backend.describe().await, "memory backend, 0 item(s)");
        d.lock().await;
        assert_eq!(err(d.create_collection("Home").await), r#"IsLocked("the keyring is locked")"#);
        assert_eq!(err(d.delete_collection("home", GIT).await), r#"IsLocked("the keyring is locked")"#);
    }

    #[tokio::test]
    async fn a_replace_whose_item_locks_during_the_access_prompt_writes_nothing() {
        let pin = ScriptedPinentry::with_gated_confirm();
        let backend = Arc::new(TestBackend::new(false, false));
        backend.inner.unlock("pw").await.unwrap();
        backend.inner.put_item(&ItemData { acl: vec![], ..stored_item("x") }).await.unwrap();
        let d = daemon_over(&backend, pin.prompter(), Config::default()).await;
        // git is not listed in the item, so replacing it asks first.
        let replace = tokio::spawn({
            let d = d.clone();
            async move { d.create_item(LOGIN_COLLECTION, new_item("replaced", true), GIT).await }
        });
        pin.entered().await;
        d.lock().await;
        pin.release().await;
        assert_eq!(err(replace.await.unwrap()), r#"IsLocked("the collection is locked")"#);
        assert_eq!(&*stored(&backend, "x").await.unwrap().secret, b"s", "the stored item is unchanged");
    }

    /// Fails instead of hanging when `op` waits for a gate that is held; well
    /// before a scripted prompt times out and lets go of it.
    async fn in_time<T>(op: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(3), op).await.unwrap()
    }

    /// Lets every other task run until it waits: they all share this thread.
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    async fn set_secret(d: Arc<Daemon>, id: &'static str, secret: &'static [u8]) -> SResult<()> {
        let secret = Zeroizing::new(secret.to_vec());
        d.update_item(id, (GIT, "change"), move |i| i.secret.clone_from(&secret)).await
    }

    #[tokio::test]
    async fn always_allow_keeps_a_secret_stored_meanwhile() {
        let (d, backend) = gated_daemon(Some(stored_item("x"))).await;
        let setting = tokio::spawn(set_secret(d.clone(), "x", b"new"));
        backend.entered.notified().await;
        let granting = tokio::spawn({
            let d = d.clone();
            async move { d.grant("/usr/bin/other", "x").await }
        });
        settle().await;
        backend.release.notify_one();
        setting.await.unwrap().unwrap();
        backend.entered.notified().await;
        backend.release.notify_one();
        granting.await.unwrap();
        for item in [stored(&backend, "x").await.unwrap(), d.keyring.lock().await.item("x").cloned().unwrap()] {
            assert_eq!(&*item.secret, b"new", "the grant did not put the old secret back");
            assert_eq!(item.acl, [GIT, "/usr/bin/other"]);
        }
    }

    #[tokio::test]
    async fn two_replacing_creates_make_one_item() {
        let (d, backend) = gated_daemon(None).await;
        let create = |label: &'static str| {
            let d = d.clone();
            tokio::spawn(async move { d.create_item(LOGIN_COLLECTION, new_item(label, true), GIT).await })
        };
        let first = create("first");
        backend.entered.notified().await;
        let second = create("second");
        settle().await;
        backend.release.notify_one();
        let path = first.await.unwrap().unwrap();
        backend.entered.notified().await;
        backend.release.notify_one();
        assert_eq!(second.await.unwrap().unwrap(), path);
        assert_eq!(backend.describe().await, "memory backend, 1 item(s)");
        let id = parse_path(path.as_str()).unwrap().1.unwrap();
        assert_eq!(d.keyring.lock().await.item(&id).unwrap().label, "second");
    }

    #[tokio::test]
    async fn an_item_that_turns_up_under_the_gate_needs_its_own_permission() {
        // The prompter fails: whoever is not listed in the item is refused.
        let (d, backend) = gated_daemon(None).await;
        let create = |label: &'static str, caller: &'static str| {
            let d = d.clone();
            tokio::spawn(async move { d.create_item(LOGIN_COLLECTION, new_item(label, true), caller).await })
        };
        let first = create("first", GIT);
        backend.entered.notified().await;
        let second = create("second", "/usr/bin/other");
        settle().await;
        backend.release.notify_one();
        let path = first.await.unwrap().unwrap();
        assert!(matches!(in_time(second).await.unwrap(), Err(SecretError::AccessDenied(_))));
        let id = parse_path(path.as_str()).unwrap().1.unwrap();
        assert_eq!(stored(&backend, &id).await.unwrap().label, "first");
        assert_eq!(backend.describe().await, "memory backend, 1 item(s)");
    }

    /// A daemon holding item "x", which `listed` may use, whose first prompt
    /// waits for the test.
    async fn daemon_with_a_gated_prompt(listed: &str) -> (Arc<Daemon>, Arc<TestBackend>, ScriptedPinentry) {
        let pin = ScriptedPinentry::with_gated_confirm();
        let backend = Arc::new(TestBackend::new(false, false));
        backend.inner.unlock("pw").await.unwrap();
        backend.inner.put_item(&ItemData { acl: vec![listed.into()], ..stored_item("x") }).await.unwrap();
        let d = daemon_over(&backend, pin.prompter(), Config::default()).await;
        (d, backend, pin)
    }

    #[tokio::test]
    async fn an_access_prompt_holds_up_no_other_write() {
        let (d, backend, pin) = daemon_with_a_gated_prompt("/usr/bin/other").await;
        let replacing = tokio::spawn({
            let d = d.clone();
            async move { d.create_item(LOGIN_COLLECTION, new_item("replaced", true), GIT).await }
        });
        pin.entered().await;
        // The item it asks about goes meanwhile: there is nothing left to replace.
        in_time(d.delete_item("x", "/usr/bin/other")).await.unwrap();
        pin.release().await;
        let path = replacing.await.unwrap().unwrap();
        assert_ne!(path.as_str(), item_path(LOGIN_COLLECTION, "x"));
        assert_eq!(backend.describe().await, "memory backend, 1 item(s)");
    }

    #[tokio::test]
    async fn a_history_question_holds_up_no_other_write_and_keeps_it() {
        let (d, backend, pin) = daemon_with_a_gated_prompt(GIT).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::EvictsForeign);
        let setting = tokio::spawn(set_secret(d.clone(), "x", b"new"));
        pin.entered().await;
        *backend.asks.lock().unwrap() = None;
        in_time(rename(&d, "x", "renamed")).await.unwrap();
        pin.release().await;
        setting.await.unwrap().unwrap();
        let item = stored(&backend, "x").await.unwrap();
        assert_eq!((item.label.as_str(), item.secret.as_slice()), ("renamed", b"new".as_slice()));
        assert_eq!(*backend.answered.lock().unwrap(), [(HistoryQuestion::EvictsForeign, HistoryAnswer::WriteToLogin)]);
    }

    #[tokio::test]
    async fn a_history_answer_counts_for_the_item_it_was_asked_about_only() {
        let (d, backend, pin) = daemon_with_a_gated_prompt(GIT).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::EvictsForeign);
        let replacing = tokio::spawn({
            let d = d.clone();
            async move { d.create_item(LOGIN_COLLECTION, new_item("replaced", true), GIT).await }
        });
        pin.entered().await;
        // Another item takes the place of the one the user is asked about.
        d.delete_item("x", GIT).await.unwrap();
        let other = stored_item("y");
        backend.inner.put_item(&other).await.unwrap();
        d.keyring.lock().await.upsert(other);
        *backend.asks.lock().unwrap() = None;
        pin.release().await;
        let path = replacing.await.unwrap().unwrap();
        assert_eq!(path.as_str(), item_path(LOGIN_COLLECTION, "y"));
        assert_eq!(stored(&backend, "y").await.unwrap().label, "replaced");
        assert!(backend.answered.lock().unwrap().is_empty(), "written without the answer about x");
    }

    #[tokio::test]
    async fn a_yes_for_this_time_counts_for_the_whole_request_and_no_longer() {
        // Allow, "Only this time", and yes to the history question; the next request is refused.
        let pin = ScriptedPinentry::with_body(
            "echo OK\nwhile IFS= read -r l; do\n  case \"$l\" in\n    CONFIRM*)\n      echo CONFIRM >> \"$0.log\"\n      case $(wc -l < \"$0.log\") in\n        *1|*3) echo OK ;;\n        *) echo 'ERR 83886179 Operation cancelled' ;;\n      esac ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n",
        );
        let state = tempfile::tempdir().unwrap();
        let (d, backend) = synced_daemon_and_backend(&[], pin.prompter(), state.path()).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::EvictsForeign);
        set_secret(d.clone(), "x", b"new").await.unwrap();
        assert_eq!(pin.confirms(), 3, "the access is not asked about again after the history question");
        assert_eq!(&*stored(&backend, "x").await.unwrap().secret, b"new");
        assert!(stored(&backend, "x").await.unwrap().acl.is_empty());
        assert!(matches!(d.delete_item("x", GIT).await, Err(SecretError::AccessDenied(_))));
        assert_eq!(pin.confirms(), 4);
        assert!(stored(&backend, "x").await.is_some());
    }

    #[tokio::test]
    async fn a_line_revoked_during_a_history_question_no_longer_allows_the_write() {
        let (d, backend, pin) = daemon_with_a_gated_prompt(GIT).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::EvictsForeign);
        let setting = tokio::spawn(set_secret(d.clone(), "x", b"new"));
        pin.entered().await;
        d.keyring.lock().await.upsert(ItemData { acl: vec![], ..stored_item("x") });
        *backend.asks.lock().unwrap() = None;
        pin.release().await;
        // A second prompt: the access itself, answered yes down to "Always allow".
        in_time(pin.entered()).await;
        pin.release().await;
        setting.await.unwrap().unwrap();
        assert_eq!(d.keyring.lock().await.item("x").unwrap().acl, [GIT]);
    }

    #[tokio::test]
    async fn a_collection_goes_only_when_every_item_in_it_may() {
        let backend = Arc::new(TestBackend::new(false, false));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        d.create_collection("Work").await.unwrap();
        d.create_item("work", new_item("mine", false), GIT).await.unwrap();
        d.create_item("work", new_item("theirs", false), "/usr/bin/other").await.unwrap();
        assert!(matches!(d.delete_collection("work", GIT).await, Err(SecretError::AccessDenied(_))));
        assert_eq!(backend.describe().await, "memory backend, 2 item(s)");
        assert!(d.keyring.lock().await.collection("work").is_some());
    }

    #[tokio::test]
    async fn always_allow_asks_a_history_question_and_saves_the_rule() {
        let state = tempfile::tempdir().unwrap();
        let pin = ScriptedPinentry::new(true);
        let (d, backend) = synced_daemon_and_backend(&[], pin.prompter(), state.path()).await;
        *backend.asks.lock().unwrap() = Some(HistoryQuestion::FirstWriteBack);
        d.authorize(GIT, "x", "read").await.unwrap();
        assert_eq!(pin.confirms(), 3, "allow, remember, and the history question");
        assert_eq!(stored(&backend, "x").await.unwrap().acl, [GIT]);
    }

    #[tokio::test]
    async fn session_items_never_wait_for_a_pull() {
        let backend = Arc::new(TestBackend::new(false, true));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        backend.gated_refreshes.store(true, Ordering::Relaxed);
        let refreshing = tokio::spawn({
            let d = d.clone();
            async move { d.refresh().await }
        });
        backend.entered.notified().await;
        let create = |label| in_time(d.create_item(SESSION_COLLECTION, new_item(label, false), GIT));
        let id = |path: OwnedObjectPath| parse_path(path.as_str()).unwrap().1.unwrap();
        let (kept, gone) = (id(create("kept").await.unwrap()), id(create("gone").await.unwrap()));
        in_time(rename(&d, &kept, "renamed")).await.unwrap();
        in_time(d.delete_item(&gone, GIT)).await.unwrap();
        // The pull, read before all that, takes nothing of it back.
        backend.release.notify_one();
        refreshing.await.unwrap();
        let k = d.keyring.lock().await;
        assert_eq!(k.item_refs(), [(SESSION_COLLECTION.to_owned(), kept.clone())]);
        assert_eq!(k.item(&kept).unwrap().label, "renamed");
    }

    #[tokio::test]
    async fn two_replacing_creates_make_one_session_item() {
        let backend = Arc::new(TestBackend::new(false, false));
        let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
        // Both wait for the keyring, then take it in turns.
        let keyring = d.keyring.lock().await;
        let create = || {
            let d = d.clone();
            tokio::spawn(async move { d.create_item(SESSION_COLLECTION, new_item("s", true), GIT).await })
        };
        let (first, second) = (create(), create());
        settle().await;
        drop(keyring);
        assert_eq!(first.await.unwrap().unwrap(), second.await.unwrap().unwrap());
        assert_eq!(d.keyring.lock().await.item_refs().len(), 1);
    }

    #[tokio::test]
    async fn a_refresh_never_brings_back_what_a_write_replaced_meanwhile() {
        let state = tempfile::tempdir().unwrap();
        let none = Prompter::new("false", Duration::from_secs(1));
        let (d, backend) = daemon_that_knows_git(none, state.path()).await;
        backend.gated_refreshes.store(true, Ordering::Relaxed);
        let refreshing = tokio::spawn({
            let d = d.clone();
            async move { d.refresh().await }
        });
        // The snapshot is taken, but not loaded yet.
        backend.entered.notified().await;
        let setting = tokio::spawn(set_secret(d.clone(), "x", b"new"));
        settle().await;
        backend.release.notify_one();
        refreshing.await.unwrap();
        setting.await.unwrap().unwrap();
        // A later change of the same item starts from the new secret.
        rename(&d, "x", "renamed").await.unwrap();
        assert_eq!(&*stored(&backend, "x").await.unwrap().secret, b"new");
    }

    #[tokio::test]
    async fn a_refresh_never_drops_a_collection_created_meanwhile() {
        let state = tempfile::tempdir().unwrap();
        let none = Prompter::new("false", Duration::from_secs(1));
        let (d, backend) = synced_daemon_and_backend(&[], none, state.path()).await;
        backend.gated_refreshes.store(true, Ordering::Relaxed);
        let refreshing = tokio::spawn({
            let d = d.clone();
            async move { d.refresh().await }
        });
        backend.entered.notified().await;
        let creating = tokio::spawn({
            let d = d.clone();
            async move { d.create_collection("Work").await }
        });
        settle().await;
        backend.release.notify_one();
        refreshing.await.unwrap();
        creating.await.unwrap().unwrap();
        assert!(d.keyring.lock().await.collection("work").is_some());
    }

    #[tokio::test]
    async fn an_item_deleted_during_its_change_stays_deleted() {
        for whole_collection in [false, true] {
            let mut item = stored_item("x");
            item.collection = "work".into();
            let backend = Arc::new(TestBackend::new(true, false));
            backend.inner.unlock("pw").await.unwrap();
            backend.inner.create_collection("Work").await.unwrap();
            backend.inner.put_item(&item).await.unwrap();
            let d = daemon_over(&backend, Prompter::new("false", Duration::from_secs(1)), Config::default()).await;
            let setting = tokio::spawn(set_secret(d.clone(), "x", b"new"));
            backend.entered.notified().await;
            let deleting = tokio::spawn({
                let d = d.clone();
                async move {
                    if whole_collection {
                        d.delete_collection("work", GIT).await
                    } else {
                        d.delete_item("x", GIT).await
                    }
                }
            });
            settle().await;
            backend.release.notify_one();
            setting.await.unwrap().unwrap();
            deleting.await.unwrap().unwrap();
            assert!(d.keyring.lock().await.item("x").is_none(), "whole collection: {whole_collection}");
            assert!(stored(&backend, "x").await.is_none());
        }
    }

    fn plain_session(seq: u64, owner: &str) -> Arc<OpenSession> {
        Arc::new(OpenSession { seq, owner: owner.into(), session: Session::open("plain", &[]).unwrap().0 })
    }

    #[test]
    fn sessions_are_capped_per_client_and_in_total() {
        let backend = Arc::new(MemoryBackend::new("pw"));
        let d = Daemon::new(
            Keyring::new(None, None),
            backend,
            Prompter::new("false", Duration::from_secs(1)),
            Config::default(),
        );
        let admit =
            |seq: u64, owner: &str, force: bool| d.admit_session(plain_session(seq, owner), &format!("/s{seq}"), force);
        for seq in 0..64 {
            assert_eq!(admit(seq, ":1.1", false), (vec![], true));
        }
        // At its own cap a client gives up its oldest session.
        assert_eq!(admit(64, ":1.1", false), (vec!["/s0".to_owned()], true));
        // Fill up the total with other clients.
        for seq in 100..(100 + SESSIONS_TOTAL as u64 - 64) {
            admit(seq, &format!(":2.{}", seq % 63), false);
        }
        assert_eq!(lock(&d.sessions).len(), SESSIONS_TOTAL);
        assert_eq!(admit(9000, ":3.1", false), (vec![], false), "full: not added unless forced");
        assert_eq!(lock(&d.sessions).len(), SESSIONS_TOTAL);
        // Forced, the client with the most sessions (ties: the lowest name)
        // loses its oldest.
        assert_eq!(admit(9001, ":3.1", true), (vec!["/s1".to_owned()], true));
        assert_eq!(lock(&d.sessions).len(), SESSIONS_TOTAL);
        assert!(lock(&d.sessions).contains_key("/s9001"));
    }
}
