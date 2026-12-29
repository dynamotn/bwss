//! Private file writes (owner-only permissions, atomic replace), and who
//! may write a file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    write_atomic(path, data, 0o600)
}

/// A new name beside `path` for the file `write_atomic` writes before it
/// renames over `path`: no other write shares it, of this file or of another
/// (the whole file name is kept, so `x` and `x.json` differ). A path without a
/// file name is returned as it is: nothing can be created there.
fn temp_path(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let Some(name) = path.file_name() else { return path.to_owned() };
    let mut name = name.to_owned();
    name.push(format!(".tmp{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
    path.with_file_name(name)
}

/// Opens the first name of `next` that is not taken, which `options` must
/// create anew. A taken one was left by a process that died with this pid, or
/// is in use by one of another pid namespace: it is never opened or removed.
fn create_fresh(
    options: &std::fs::OpenOptions,
    next: &mut dyn FnMut() -> PathBuf,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    let mut left = 1000;
    loop {
        let path = next();
        match options.open(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && left > 0 => left -= 1,
            file => return file.map(|f| (path, f)),
        }
    }
}

/// Test seam: `write_atomic` cannot write the paths in it, for any user.
#[cfg(test)]
static UNWRITABLE: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Makes every write of `path` fail, until `make_writable`.
#[cfg(test)]
pub fn make_unwritable(path: &Path) {
    crate::sync::lock(&UNWRITABLE).insert(path.to_owned());
}

#[cfg(test)]
pub fn make_writable(path: &Path) {
    crate::sync::lock(&UNWRITABLE).remove(path);
}

/// Replaces `path` atomically with a file of permission bits `mode`. On an
/// error `path` is as it was and nothing is left beside it.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    #[cfg(test)]
    if crate::sync::lock(&UNWRITABLE).contains(path) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let (tmp, file) = create_fresh(&opts, &mut || temp_path(path))?;
    let written = fill(file, data, mode).and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Writes `data` to the new file `f` and syncs it.
fn fill(mut f: std::fs::File, data: &[u8], mode: u32) -> std::io::Result<()> {
    // The umask may have taken bits away: set exactly `mode`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    f.write_all(data)?;
    f.sync_all()
}

/// Serializes `value` first and writes only a complete document: when it
/// cannot be serialized the file on disk is left as it was.
pub fn write_json_private(path: &Path, value: &impl serde::Serialize) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    write_private(path, &bytes)
}

/// Creates `dir` (and its parents) with mode 0700, and tightens `dir`
/// itself to 0700 when it already exists with more.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    create_private_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir)?.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & 0o700))?;
        }
    }
    Ok(())
}

/// The user this process runs as, for "could this user write that file?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Effective user id.
    pub uid: u32,
    /// Effective and supplementary group ids; `None` when unknown, in which
    /// case every group counts as the user's.
    pub groups: Option<Vec<u32>>,
}

impl User {
    #[cfg(target_os = "linux")]
    pub fn current() -> std::io::Result<User> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        user_from_status(&status)
    }

    /// Without `/proc`: a new file is owned by the effective user id.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub fn current() -> std::io::Result<User> {
        use std::os::unix::fs::MetadataExt;
        let probe = tempfile_path();
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&probe)?;
        let uid = file.metadata().map(|m| m.uid());
        let _ = std::fs::remove_file(&probe);
        Ok(User { uid: uid?, groups: None })
    }

    /// Whether this user can change a file with these permission bits: as
    /// root, as its owner (who may chmod it), or through a write bit.
    pub fn may_write(&self, mode: u32, owner: u32, group: u32) -> bool {
        if self.uid == 0 || owner == self.uid || mode & 0o002 != 0 {
            return true;
        }
        mode & 0o020 != 0 && self.groups.as_ref().is_none_or(|groups| groups.contains(&group))
    }

    #[cfg(unix)]
    pub fn may_write_file(&self, meta: &std::fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt;
        self.may_write(meta.mode(), meta.uid(), meta.gid())
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn tempfile_path() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("bwss-uid-{}-{nanos}", std::process::id()))
}

#[cfg_attr(all(not(target_os = "linux"), not(test)), expect(dead_code, reason = "Linux only; tested everywhere"))]
fn user_from_status(status: &str) -> std::io::Result<User> {
    parse_status(status).ok_or_else(|| std::io::Error::other("cannot read the user from /proc/self/status"))
}

/// The effective uid and the groups from `/proc/<pid>/status`.
fn parse_status(status: &str) -> Option<User> {
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map(str::split_whitespace);
    let effective = |name: &str| field(name)?.nth(1)?.parse::<u32>().ok();
    let uid = effective("Uid:")?;
    let mut groups: Vec<u32> = field("Groups:")?.map(str::parse).collect::<Result<_, _>>().ok()?;
    groups.push(effective("Gid:")?);
    Some(User { uid, groups: Some(groups) })
}

pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    struct Unserializable;

    impl serde::Serialize for Unserializable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("cannot serialize"))
        }
    }

    #[test]
    fn save_failure_never_writes_an_empty_file() {
        // Unique to this test and removed when it ends, even when it fails.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        write_json_private(&path, &serde_json::json!({ "kept": true })).unwrap();
        let err = write_json_private(&path, &Unserializable).unwrap_err();
        assert!(err.to_string().contains("cannot serialize"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"kept":true}"#);
    }

    #[test]
    fn a_file_in_a_directory_that_cannot_be_created_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("a-file");
        std::fs::write(&blocker, b"x").unwrap();
        let e = write_private(&blocker.join("child/state.json"), b"{}").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotADirectory, "{e}");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"x", "the blocking file is untouched");
        let e = ensure_private_dir(&blocker.join("sub")).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotADirectory, "{e}");
    }

    #[test]
    fn a_status_without_the_ids_is_an_error_naming_the_file() {
        let e = user_from_status("Name:\tbwss\n").unwrap_err();
        assert!(e.to_string().contains("/proc/self/status"), "{e}");
        let ok = user_from_status("Uid:\t1\t2\t2\t2\nGid:\t3\t4\t4\t4\nGroups:\n").unwrap();
        assert_eq!(ok, User { uid: 2, groups: Some(vec![4]) });
    }

    #[test]
    fn a_path_without_a_parent_cannot_be_written() {
        let e = write_atomic(Path::new(""), b"x", 0o600).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}");
        let e = write_atomic(Path::new("/"), b"x", 0o600).unwrap_err();
        // EISDIR on Linux, EEXIST on macOS.
        assert!(matches!(e.kind(), std::io::ErrorKind::IsADirectory | std::io::ErrorKind::AlreadyExists), "{e}");
    }

    #[test]
    fn the_user_comes_from_the_effective_ids() {
        let status = "Name:\tbwss\nUid:\t1000\t1001\t1001\t1001\nGid:\t100\t101\t101\t101\nGroups:\t10 20 \n";
        assert_eq!(parse_status(status), Some(User { uid: 1001, groups: Some(vec![10, 20, 101]) }));
        assert_eq!(parse_status("Uid:\t1\t2\t2\t2\nGid:\t3\t4\t4\t4\nGroups:\n").unwrap().groups, Some(vec![4]));
        assert_eq!(parse_status("Uid:\t1\n"), None);
        assert_eq!(parse_status("Uid:\t1\t2\nGid:\t3\t4\nGroups:\tx\n"), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_current_user_owns_the_files_it_creates() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let me = User::current().unwrap();
        assert_eq!(std::fs::metadata(dir.path()).unwrap().uid(), me.uid);
        assert!(me.may_write_file(&std::fs::metadata(dir.path()).unwrap()));
    }

    #[test]
    fn a_new_file_skips_taken_names_and_gives_up_after_many() {
        let dir = tempfile::tempdir().unwrap();
        let name = |n: u64| dir.path().join(n.to_string());
        std::fs::write(name(0), b"theirs").unwrap();
        std::fs::write(name(1), b"theirs").unwrap();
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut n = 0..;
        let (path, _) = create_fresh(&opts, &mut || name(n.next().unwrap())).unwrap();
        assert_eq!(path, name(2));
        assert_eq!(std::fs::read(name(0)).unwrap(), b"theirs", "a taken file is untouched");
        let e = create_fresh(&opts, &mut || name(0)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        let e = create_fresh(&opts, &mut || dir.path().join("missing/x")).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn no_two_writes_share_a_temporary_file() {
        let (x, json) = (temp_path(Path::new("/d/x")), temp_path(Path::new("/d/x.json")));
        let shown = |p: &Path| p.to_str().unwrap().to_owned();
        let own = |name: &str| format!("/d/{name}.tmp{}-", std::process::id());
        assert!(shown(&x).starts_with(&own("x")));
        assert!(shown(&json).starts_with(&own("x.json")));
        assert_ne!(x, temp_path(Path::new("/d/x")), "a second write of the same file");
    }

    #[test]
    fn concurrent_writes_of_one_file_leave_one_of_them_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let threads: Vec<_> = (1..=8u8)
            .map(|n| {
                let path = path.clone();
                std::thread::spawn(move || {
                    (0..20).try_for_each(|_| write_private(&path, &vec![n; 1000 * usize::from(n)]))
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap().unwrap();
        }
        let got = std::fs::read(&path).unwrap();
        let n = *got.first().unwrap();
        assert_eq!(got, vec![n; 1000 * usize::from(n)]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no temporary file is left");
    }

    #[test]
    fn a_failed_write_leaves_the_target_and_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        assert!(write_private(&target, b"x").is_err(), "a file cannot replace a directory");
        assert!(target.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_file_gets_exactly_the_mode_asked_for() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        for mode in [0o666, 0o600] {
            write_atomic(&path, b"x", mode).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, mode);
        }
    }

    #[test]
    fn who_may_write_a_file() {
        let user = User { uid: 1000, groups: Some(vec![50]) };
        assert!(user.may_write(0o444, 1000, 0), "the owner may chmod");
        assert!(!user.may_write(0o755, 0, 0));
        assert!(user.may_write(0o757, 0, 0));
        assert!(user.may_write(0o775, 0, 50));
        assert!(!user.may_write(0o775, 0, 51));
        assert!(User { uid: 0, groups: Some(vec![]) }.may_write(0o555, 1, 1), "root writes anything");
        assert!(User { uid: 1000, groups: None }.may_write(0o775, 0, 51), "unknown groups count as ours");
    }

    #[cfg(unix)]
    #[test]
    fn private_dirs_are_created_or_tightened_to_0700() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("a/b");
        ensure_private_dir(&new).unwrap();
        assert_eq!(std::fs::metadata(&new).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&new).unwrap();
        assert_eq!(std::fs::metadata(&new).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
