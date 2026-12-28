//! Asks the user things through a pinentry program (Assuan protocol), the
//! same mechanism gpg-agent uses: `pinentry-gnome3`, `pinentry-qt`, ... all
//! work, and tests plug in a scripted one.

use std::process::Stdio;
use std::time::Duration;

use dybw_core::vault::write::HistoryAnswer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use zeroize::Zeroizing;

/// Answer to an access confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    Once,
    Always,
    Deny,
}

#[derive(Debug, thiserror::Error)]
pub enum PromptError {
    #[error("could not run the prompter {0:?}: {1}")]
    Spawn(String, std::io::Error),
    #[error("refusing to run the prompter: {0}")]
    Untrusted(String),
    #[error("prompter protocol error: {0}")]
    Protocol(String),
    #[error("the prompt timed out")]
    Timeout,
}

// libgpg-error codes as pinentry reports them (source 5 = pinentry).
const ERR_CANCELED: &str = "83886179";
const ERR_NOT_CONFIRMED: &str = "83886194";

/// The error code of an `ERR` reply: its first word, compared whole.
fn err_code(err: &str) -> &str {
    err.split_whitespace().next().unwrap_or_default()
}

/// Whether an `ERR` reply is the user's own "no": cancel or not confirmed.
fn is_users_no(err: &str) -> bool {
    matches!(err_code(err), ERR_CANCELED | ERR_NOT_CONFIRMED)
}

/// Checks the program again right before it runs (ADR 0008: a pinentry
/// that became writable since the daemon started is refused).
pub type Guard = std::sync::Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

#[derive(Clone)]
pub struct Prompter {
    program: String,
    timeout: Duration,
    guard: Option<Guard>,
}

/// The longest line of the protocol: 1000 bytes and its line end.
const LINE_MAX: usize = 1002;

struct Conversation {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    /// What was read and not used yet. It never grows past the `LINE_MAX`
    /// bytes it starts with, as that would leave a copy of the PIN behind.
    unread: Zeroizing<Vec<u8>>,
}

/// Characters that are not controls but still change what text looks like:
/// the line and paragraph separators (U+2028, U+2029) and every character of
/// general category Cf (Unicode 15.1), which std cannot query: soft hyphen,
/// Arabic and Syriac marks, ZWSP/ZWNJ/ZWJ, LRM/RLM/ALM, the bidi embeddings,
/// overrides and isolates, invisible operators, BOM, interlinear
/// annotation, a few script-specific format marks, and the tag characters.
const INVISIBLE: &[(char, char)] = &[
    ('\u{ad}', '\u{ad}'),
    ('\u{600}', '\u{605}'),
    ('\u{61c}', '\u{61c}'),
    ('\u{6dd}', '\u{6dd}'),
    ('\u{70f}', '\u{70f}'),
    ('\u{890}', '\u{891}'),
    ('\u{8e2}', '\u{8e2}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{2028}', '\u{202e}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{110bd}', '\u{110bd}'),
    ('\u{110cd}', '\u{110cd}'),
    ('\u{13430}', '\u{1343f}'),
    ('\u{1bca0}', '\u{1bca3}'),
    ('\u{1d173}', '\u{1d17a}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
];

/// Whether `c` is in [`INVISIBLE`].
pub fn is_invisible(c: char) -> bool {
    INVISIBLE.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
}

/// `s` on one line for a prompt: line breaks, every other control character
/// and every invisible format character (bidi overrides included) become
/// U+FFFD, so a file name or a label cannot add or reorder text.
pub fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() || is_invisible(c) { '\u{fffd}' } else { c }).collect()
}

fn escape(s: &str) -> String {
    s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A")
}

fn unescape(s: &str) -> Zeroizing<String> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while let Some(&c) = bytes.get(i) {
        if c == b'%'
            && i + 2 < bytes.len()
            && let Some(b) = bytes
                .get(i + 1..i + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    // As `from_utf8_lossy`, with room for a U+FFFD per byte so that it never grows.
    let mut text = Zeroizing::new(String::with_capacity(out.len() * 3));
    for chunk in out.utf8_chunks() {
        text.push_str(chunk.valid());
        text.push_str(if chunk.invalid().is_empty() { "" } else { "\u{fffd}" });
    }
    text
}

/// `a` and `b` in one string that never grows.
fn join(a: &str, b: &str) -> Zeroizing<String> {
    let mut joined = Zeroizing::new(String::with_capacity(a.len() + b.len()));
    joined.push_str(a);
    joined.push_str(b);
    joined
}

/// A failed read from or write to the prompter.
fn io_error(e: std::io::Error) -> PromptError {
    PromptError::Protocol(e.to_string())
}

enum Reply {
    Ok(Option<Zeroizing<String>>),
    Err(String),
}

impl Conversation {
    async fn start(program: &str) -> Result<Self, PromptError> {
        let mut child = Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| PromptError::Spawn(program.to_owned(), e))?;
        let stdin = child.stdin.take().ok_or(PromptError::Protocol("no stdin".into()))?;
        let stdout = child.stdout.take().ok_or(PromptError::Protocol("no stdout".into()))?;
        let unread = Zeroizing::new(Vec::with_capacity(LINE_MAX));
        let mut c = Conversation { child, stdin, stdout, unread };
        match c.read_reply().await? {
            Reply::Ok(_) => Ok(c),
            Reply::Err(e) => Err(PromptError::Protocol(format!("greeting: {e}"))),
        }
    }

    /// The next line with its line end. A last line without one is cut off, so
    /// it counts as the end of the output.
    async fn read_line(&mut self) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        loop {
            if let Some(end) = self.unread.iter().position(|&b| b == b'\n') {
                return Ok(Zeroizing::new(self.unread.drain(..=end).collect()));
            }
            let room = LINE_MAX - self.unread.len();
            if room == 0 {
                return Err(PromptError::Protocol("a line is too long".into()));
            }
            // `take`, as the vector may have been given more than it asked for.
            let mut stdout = (&mut self.stdout).take(room as u64);
            if stdout.read_buf(&mut *self.unread).await.map_err(io_error)? == 0 {
                return Err(PromptError::Protocol("prompter exited".into()));
            }
        }
    }

    async fn read_reply(&mut self) -> Result<Reply, PromptError> {
        let mut data: Option<Zeroizing<String>> = None;
        loop {
            let line = self.read_line().await?;
            let line = std::str::from_utf8(&line).map_err(|e| PromptError::Protocol(e.to_string()))?;
            let line = line.trim_end_matches(['\r', '\n']);
            if line == "OK" || line.starts_with("OK ") {
                return Ok(Reply::Ok(data));
            }
            if let Some(rest) = line.strip_prefix("ERR ") {
                return Ok(Reply::Err(rest.to_owned()));
            }
            if let Some(d) = line.strip_prefix("D ") {
                let chunk = unescape(d);
                data = Some(match data.take() {
                    Some(prev) => join(&prev, &chunk),
                    None => chunk,
                });
            }
            // "S" status and "#" comment lines are ignored.
        }
    }

    async fn command(&mut self, cmd: &str) -> Result<Reply, PromptError> {
        self.stdin.write_all(cmd.as_bytes()).await.map_err(io_error)?;
        self.stdin.write_all(b"\n").await.map_err(io_error)?;
        self.stdin.flush().await.map_err(io_error)?;
        self.read_reply().await
    }

    async fn set(&mut self, cmd: &str, value: &str) -> Result<(), PromptError> {
        match self.command(&format!("{cmd} {}", escape(value))).await? {
            Reply::Ok(_) => Ok(()),
            Reply::Err(e) => Err(PromptError::Protocol(format!("{cmd}: {e}"))),
        }
    }

    async fn finish(mut self) {
        let _ = self.command("BYE").await;
        let _ = self.child.wait().await;
    }
}

impl Prompter {
    pub fn new(program: impl Into<String>, timeout: Duration) -> Self {
        Prompter { program: program.into(), timeout, guard: None }
    }

    /// A prompter that runs `guard` on the program before every start.
    pub fn guarded(program: impl Into<String>, timeout: Duration, guard: Guard) -> Self {
        Prompter { guard: Some(guard), ..Self::new(program, timeout) }
    }

    async fn start(&self) -> Result<Conversation, PromptError> {
        if let Some(guard) = &self.guard {
            guard(&self.program).map_err(PromptError::Untrusted)?;
        }
        Conversation::start(&self.program).await
    }

    /// Asks for a password; `None` when the user cancelled.
    pub async fn password(
        &self,
        description: &str,
        error: Option<&str>,
    ) -> Result<Option<Zeroizing<String>>, PromptError> {
        tokio::time::timeout(self.timeout, async {
            let mut c = self.start().await?;
            c.set("SETTITLE", "Unlock keyring").await?;
            c.set("SETDESC", description).await?;
            c.set("SETPROMPT", "Master password:").await?;
            if let Some(e) = error {
                c.set("SETERROR", e).await?;
            }
            let reply = c.command("GETPIN").await?;
            c.finish().await;
            match reply {
                Reply::Ok(pin) => Ok(Some(pin.unwrap_or_default())),
                Reply::Err(e) if err_code(&e) == ERR_CANCELED => Ok(None),
                Reply::Err(e) => Err(PromptError::Protocol(format!("GETPIN: {e}"))),
            }
        })
        .await
        .map_err(|_| PromptError::Timeout)?
    }

    /// Asks a history question (ADR 0016) with its three answers: "Write to
    /// the login" (OK), "Keep the app's value separate" (not OK) and
    /// "Cancel". `None` is the user's cancel.
    pub async fn history(&self, description: &str) -> Result<Option<HistoryAnswer>, PromptError> {
        tokio::time::timeout(self.timeout, async {
            let mut c = self.start().await?;
            c.set("SETTITLE", "Keyring write").await?;
            c.set("SETDESC", description).await?;
            c.set("SETOK", "Write to the login").await?;
            c.set("SETNOTOK", "Keep the app's value separate").await?;
            c.set("SETCANCEL", "Cancel").await?;
            let reply = c.command("CONFIRM").await?;
            c.finish().await;
            match reply {
                Reply::Ok(_) => Ok(Some(HistoryAnswer::WriteToLogin)),
                Reply::Err(e) if err_code(&e) == ERR_NOT_CONFIRMED => Ok(Some(HistoryAnswer::KeepSeparate)),
                Reply::Err(e) if err_code(&e) == ERR_CANCELED => Ok(None),
                Reply::Err(e) => Err(PromptError::Protocol(format!("CONFIRM: {e}"))),
            }
        })
        .await
        .map_err(|_| PromptError::Timeout)?
    }

    /// Asks whether an application may use an item. Without `offer_always`
    /// there is no second question: the answer is `Once` or `Deny`.
    pub async fn confirm(&self, description: &str, offer_always: bool) -> Result<Confirm, PromptError> {
        tokio::time::timeout(self.timeout, async {
            let mut c = self.start().await?;
            c.set("SETTITLE", "Keyring access").await?;
            c.set("SETDESC", description).await?;
            c.set("SETOK", "Allow").await?;
            c.set("SETCANCEL", "Deny").await?;
            // Only an explicit OK grants anything. Cancel and "not confirmed"
            // are the user's no; any other error means the question was never
            // put (pinentry-curses without a terminal, ...) and is a failure.
            let allowed = match c.command("CONFIRM").await? {
                Reply::Ok(_) => true,
                Reply::Err(e) if is_users_no(&e) => false,
                Reply::Err(e) => {
                    c.finish().await;
                    return Err(PromptError::Protocol(format!("CONFIRM: {e}")));
                }
            };
            if !allowed || !offer_always {
                c.finish().await;
                return Ok(if allowed { Confirm::Once } else { Confirm::Deny });
            }
            c.set("SETDESC", "Remember this decision for this application?").await?;
            c.set("SETOK", "Always allow").await?;
            c.set("SETCANCEL", "Only this time").await?;
            let remember = matches!(c.command("CONFIRM").await?, Reply::Ok(_));
            c.finish().await;
            Ok(if remember { Confirm::Always } else { Confirm::Once })
        })
        .await
        .map_err(|_| PromptError::Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_guarded_prompter_checks_the_program_before_each_start() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let refuse: Guard = std::sync::Arc::new(move |p: &str| {
            log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(p.to_owned());
            Err(format!("{p} became writable"))
        });
        let p = Prompter::guarded("/nonexistent/pinentry", Duration::from_secs(1), refuse);
        let e = p.password("x", None).await.err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(e, "refusing to run the prompter: /nonexistent/pinentry became writable");
        assert!(matches!(p.confirm("x", true).await, Err(PromptError::Untrusted(_))));
        assert_eq!(
            seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len(),
            2,
            "checked before every start"
        );

        let allow: Guard = std::sync::Arc::new(|_: &str| Ok(()));
        let p = Prompter::guarded("/nonexistent/pinentry", Duration::from_secs(1), allow);
        assert!(matches!(p.password("x", None).await, Err(PromptError::Spawn(..))), "allowed, then started");
    }

    /// A scripted pinentry from `tests/fixtures/pinentry/`.
    fn scripted(name: &str, timeout: Duration) -> Prompter {
        Prompter::new(format!("{}/tests/fixtures/pinentry/{name}", env!("CARGO_MANIFEST_DIR")), timeout)
    }

    /// The message of the error in `result`, if it is one; a reply is never printed.
    fn error_of<T>(result: Result<T, PromptError>) -> Option<String> {
        result.err().as_ref().map(ToString::to_string)
    }

    const LONG: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn a_pin_in_several_data_lines_is_joined_and_status_lines_are_ignored() {
        let pin = scripted("chunked_pin.sh", LONG).password("d", None).await;
        assert_eq!(pin.ok().flatten().as_deref().map(String::as_str), Some("abc100%"));
    }

    /// A conversation just started with a pinentry from `tests/fixtures/pinentry/`.
    async fn conversation(name: &str) -> Conversation {
        scripted(name, LONG).start().await.unwrap_or_else(|e| panic!("{e}"))
    }

    /// The data of the next reply, which must be an OK.
    async fn data(c: &mut Conversation) -> Zeroizing<String> {
        let reply = c.read_reply().await.unwrap_or_else(|e| panic!("{e}"));
        let Reply::Ok(Some(data)) = reply else { panic!("not an OK with data") };
        data
    }

    #[tokio::test]
    async fn replies_that_do_not_line_up_with_the_writes_are_split_in_one_buffer() {
        let mut c = conversation("split_replies.sh").await;
        let buffer = c.unread.as_ptr();
        assert_eq!(*data(&mut c).await, "ab", "sent together with the greeting");
        assert_eq!(*data(&mut c).await, "cdef", "a line in two pieces");
        assert_eq!(c.unread.as_ptr(), buffer, "never moved, so no copy of the PIN is left behind");
    }

    #[tokio::test]
    async fn a_line_is_at_most_as_long_as_the_protocol_allows() {
        let mut c = conversation("long_line.sh").await;
        let (buffer, capacity) = (c.unread.as_ptr(), c.unread.capacity());
        assert_eq!(data(&mut c).await.len(), 998);
        assert_eq!(error_of(c.read_reply().await).as_deref(), Some("prompter protocol error: a line is too long"));
        assert_eq!((c.unread.as_ptr(), c.unread.capacity()), (buffer, capacity), "the buffer never grew");
    }

    #[tokio::test]
    async fn a_reply_cut_off_before_its_line_end_is_no_answer() {
        let p = scripted("cut_off.sh", LONG);
        assert_eq!(error_of(p.confirm("d", false).await).as_deref(), Some("prompter protocol error: prompter exited"));
    }

    #[test]
    fn bytes_that_are_not_text_become_replacement_characters_without_growing() {
        let text = unescape("a%FF%FEb%C3%A9");
        assert_eq!(*text, "a\u{fffd}\u{fffd}b\u{e9}");
        assert_eq!(text.capacity(), 3 * 6, "still what it started with");
        assert_eq!(*join("a", "b"), "ab");
    }

    #[tokio::test]
    async fn the_error_of_the_last_attempt_is_shown_in_the_dialog() {
        let p = scripted("echo_error.sh", LONG);
        let pin = p.password("d", Some("Wrong password, 50%\nTry again")).await;
        // SETERROR is escaped on the wire; the script hands it back as it got
        // it, and the reply is unescaped again: the text makes the round trip.
        assert_eq!(pin.ok().flatten().as_deref().map(String::as_str), Some("Wrong password, 50%\nTry again"));
        let pin = p.password("d", None).await;
        assert_eq!(pin.ok().flatten().as_deref().map(String::as_str), Some(""), "no error, nothing shown");
    }

    #[tokio::test]
    async fn cancelling_the_dialog_is_no_password_and_no_error() {
        let pin = scripted("cancelled.sh", LONG).password("d", None).await;
        assert!(matches!(pin, Ok(None)), "cancelling is neither a password nor an error");
    }

    #[tokio::test]
    async fn a_pinentry_that_refuses_the_greeting_is_a_protocol_error() {
        let p = scripted("greeting_err.sh", LONG);
        assert_eq!(
            error_of(p.password("d", None).await).as_deref(),
            Some("prompter protocol error: greeting: 83886360 no display")
        );
        assert_eq!(
            error_of(p.confirm("d", false).await).as_deref(),
            Some("prompter protocol error: greeting: 83886360 no display")
        );
    }

    #[tokio::test]
    async fn a_pinentry_that_refuses_an_option_names_it() {
        let p = scripted("set_err.sh", LONG);
        assert_eq!(
            error_of(p.password("d", None).await).as_deref(),
            Some("prompter protocol error: SETTITLE: 83886360 option refused")
        );
    }

    #[tokio::test]
    async fn a_getpin_error_that_is_not_a_cancel_is_a_protocol_error() {
        let p = scripted("getpin_err.sh", LONG);
        assert_eq!(
            error_of(p.password("d", None).await).as_deref(),
            Some("prompter protocol error: GETPIN: 83918950 Inappropriate ioctl for device")
        );
    }

    #[tokio::test]
    async fn output_that_is_not_text_is_a_protocol_error() {
        let p = scripted("not_utf8.sh", LONG);
        let e = error_of(p.password("d", None).await).unwrap_or_default().to_lowercase();
        assert!(e.starts_with("prompter protocol error: ") && e.contains("utf-8"), "{e}");
    }

    #[tokio::test]
    async fn a_pinentry_that_stopped_listening_is_a_protocol_error() {
        let p = scripted("stdin_closed.sh", LONG);
        assert_eq!(
            error_of(p.password("d", None).await).as_deref(),
            Some("prompter protocol error: Broken pipe (os error 32)")
        );
    }

    #[tokio::test]
    async fn a_history_question_has_three_answers() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let answering = |reply: &str| {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.path().join(format!("pinentry-{}", reply.len()));
            let body = format!(
                "#!/bin/sh\necho OK\nwhile IFS= read -r l; do\n  printf '%s\\n' \"$l\" >> \"$0.log\"\n  case \"$l\" in\n    CONFIRM*) echo '{reply}' ;;\n    BYE*) echo OK; exit 0 ;;\n    *) echo OK ;;\n  esac\ndone\n"
            );
            std::fs::write(&path, body).unwrap_or_else(|e| panic!("{e}"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
            (Prompter::new(path.to_string_lossy(), LONG), path)
        };
        let (p, path) = answering("OK");
        assert_eq!(p.history("d").await.ok().flatten(), Some(HistoryAnswer::WriteToLogin));
        let log = std::fs::read_to_string(path.with_extension("log")).unwrap_or_default();
        for line in ["SETOK Write to the login", "SETNOTOK Keep the app's value separate", "SETCANCEL Cancel"] {
            assert!(log.lines().any(|l| l == line), "{line}: {log}");
        }
        let (p, _) = answering("ERR 83886194 Not confirmed");
        assert_eq!(p.history("d").await.ok().flatten(), Some(HistoryAnswer::KeepSeparate));
        let (p, _) = answering("ERR 83886179 Operation cancelled");
        assert!(matches!(p.history("d").await, Ok(None)));
        let (p, _) = answering("ERR 1 no tty");
        assert_eq!(error_of(p.history("d").await).as_deref(), Some("prompter protocol error: CONFIRM: 1 no tty"));
    }

    #[tokio::test]
    async fn a_pinentry_that_never_answers_times_out() {
        let p = scripted("silent.sh", Duration::from_millis(200));
        assert_eq!(error_of(p.password("d", None).await).as_deref(), Some("the prompt timed out"));
        assert_eq!(error_of(p.confirm("d", true).await).as_deref(), Some("the prompt timed out"));
        assert_eq!(error_of(p.history("d").await).as_deref(), Some("the prompt timed out"));
    }

    #[test]
    fn one_line_replaces_line_breaks_and_controls() {
        assert_eq!(one_line("/usr/bin/git"), "/usr/bin/git");
        assert_eq!(
            one_line("a\nb\rc\td\u{1b}e\u{7f}f\u{9b}g\u{2028}h\u{2029}i"),
            "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\u{fffd}f\u{fffd}g\u{fffd}h\u{fffd}i"
        );
        assert_eq!(one_line("naïve ✓"), "naïve ✓");
    }

    /// Every character the review named, plus the rest of category Cf.
    const INVISIBLE: &[char] = &[
        '\u{ad}',
        '\u{61c}',
        '\u{200b}',
        '\u{200c}',
        '\u{200d}',
        '\u{200e}',
        '\u{200f}',
        '\u{202a}',
        '\u{202b}',
        '\u{202c}',
        '\u{202d}',
        '\u{202e}',
        '\u{2060}',
        '\u{2061}',
        '\u{2062}',
        '\u{2063}',
        '\u{2064}',
        '\u{2066}',
        '\u{2067}',
        '\u{2068}',
        '\u{2069}',
        '\u{feff}',
        '\u{2028}',
        '\u{2029}',
        '\u{600}',
        '\u{6dd}',
        '\u{180e}',
        '\u{206f}',
        '\u{fffb}',
        '\u{110bd}',
        '\u{e0001}',
        '\u{e007f}',
    ];

    #[test]
    fn one_line_replaces_bidi_and_other_invisible_format_characters() {
        for &c in INVISIBLE {
            assert_eq!(one_line(&format!("a{c}b")), "a\u{fffd}b", "U+{:04X}", u32::from(c));
            assert!(is_invisible(c), "U+{:04X}", u32::from(c));
        }
        for c in ['a', ' ', 'é', '\u{2010}', '\u{2070}', '\u{fffd}', '\u{e0080}'] {
            assert!(!is_invisible(c), "U+{:04X}", u32::from(c));
        }
    }

    #[test]
    fn escaping_round_trips() {
        let s = "50% off\nline two\r";
        assert_eq!(escape(s), "50%25 off%0Aline two%0D");
        assert_eq!(&*unescape(&escape(s)), s);
        assert_eq!(&*unescape("pa%25ss%"), "pa%ss%");
        assert_eq!(&*unescape("%zz"), "%zz");
    }

    #[test]
    fn a_percent_escape_at_the_very_end_is_decoded() {
        assert_eq!(&*unescape("%41"), "A", "the whole string");
        assert_eq!(&*unescape("pin%25"), "pin%");
        assert_eq!(&*unescape("line%0A"), "line\n");
        assert_eq!(&*unescape("%4"), "%4", "a truncated escape stays as sent");
    }

    #[test]
    fn only_hex_digits_form_a_percent_escape() {
        // from_str_radix would accept a sign.
        assert_eq!(&*unescape("%+5x"), "%+5x");
        assert_eq!(&*unescape("%-1"), "%-1");
    }

    #[test]
    fn only_cancel_and_not_confirmed_are_a_users_no() {
        assert!(is_users_no("83886179 Operation cancelled"));
        assert!(is_users_no("83886194 Not confirmed"));
        assert!(!is_users_no("83918950 Inappropriate ioctl for device"));
        assert!(!is_users_no("garbage"));
        assert!(!is_users_no("838861790 longer code"), "the whole code, not a prefix");
        assert!(!is_users_no("838861940"));
        assert!(is_users_no("83886179"));
    }
}
