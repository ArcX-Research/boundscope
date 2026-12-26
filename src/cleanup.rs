//! Run-owned scratch space. Only the owner of a live or abandoned run's
//! exclusive lock removes its directory. A published report is never inside it.
use crate::{
    Result,
    files::Directory,
    report::{Store, valid_report_id},
};
use std::{
    ffi::{CString, OsStr},
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::DirBuilderExt},
    },
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 8192;
const MAX_DEPTH: usize = 64;

pub(crate) fn warn() {
    let _ = writeln!(
        io::stderr(),
        "boundscope: could not clean up all temporary run files"
    );
}

pub(crate) struct Workspace {
    root: Directory,
    name: String,
}

impl Workspace {
    pub(crate) fn create(store: &Store, id: &str) -> Result<(Self, PathBuf)> {
        if !valid_report_id(id) {
            return Err("invalid workspace identity".into());
        }
        let name = format!(".work-{id}");
        let root = Directory::open(&store.root)?;
        let path = store.root.join(&name);
        // The trace ID is random, and creation is exclusive. A collision
        // must never make us adopt a pre-existing directory.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| "cannot create the run workspace")?;
        Ok((Self { root, name }, path))
    }

    pub(crate) fn remove(&self) -> Result<()> {
        let mut remaining = MAX_ENTRIES;
        remove(&self.root, self.name.as_ref(), 0, &mut remaining)
    }
}

fn remove(parent: &Directory, name: &OsStr, depth: usize, remaining: &mut usize) -> Result<()> {
    if depth > MAX_DEPTH || *remaining == 0 {
        return Err("temporary tree exceeds cleanup limits".into());
    }
    *remaining -= 1;
    let fd = parent.as_raw_fd();
    let entry = CString::new(name.as_bytes()).map_err(|_| "invalid temporary name")?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: parent owns fd, entry is one NUL-terminated component from
    // the directory listing or a validated workspace name. fstatat writes
    // the complete struct on success and never follows a link.
    if unsafe {
        libc::fstatat(
            fd,
            entry.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err("cannot inspect a temporary entry".into());
    }
    // SAFETY: fstatat succeeded and filled stat.
    let stat = unsafe { stat.assume_init() };
    let flags = if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
        let mut owner = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fd still denotes the open parent directory. Read owner
        // only if fstat initialized it, and refuse mounted filesystems.
        if unsafe { libc::fstat(fd, owner.as_mut_ptr()) } != 0
            || unsafe { owner.assume_init() }.st_dev != stat.st_dev
        {
            return Err("refusing to cross a filesystem during cleanup".into());
        }
        if stat.st_mode & 0o700 != 0o700 {
            // SAFETY: use the same live parent and name, never following a
            // symlink. Restore access on directories only, never on files
            // (which could be hard links to a file outside the workspace).
            if unsafe { libc::fchmodat(fd, entry.as_ptr(), 0o700, libc::AT_SYMLINK_NOFOLLOW) } != 0
            {
                return Err("cannot restore access to a temporary directory".into());
            }
        }
        let dir = parent.directory(Path::new(name))?;
        let (children, more) = dir.names(*remaining)?;
        if more {
            return Err("temporary tree exceeds cleanup limits".into());
        }
        for child in children {
            remove(&dir, &child, depth + 1, remaining)?;
        }
        libc::AT_REMOVEDIR
    } else if depth == 0 {
        return Err("workspace is not a directory".into());
    } else {
        0
    };
    // SAFETY: parent still owns fd and entry is still live. unlinkat never
    // follows a symbolic link and AT_REMOVEDIR requires an empty directory.
    if unsafe { libc::unlinkat(fd, entry.as_ptr(), flags) } != 0 {
        return Err("cannot remove a temporary entry".into());
    }
    Ok(())
}

/// Bound recovery by the number of active or abandoned locks, independent
/// of the number of saved reports. Ignore old, unassociated working trees.
pub(crate) fn sweep(store: &Store) -> Result<()> {
    let root = Directory::open(&store.root)?;
    match fs::symlink_metadata(store.root.join("locks")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("cannot inspect run lock directory".into()),
        Ok(_) => (),
    }
    let locks = root.directory(Path::new("locks"))?;
    let (names, more) = locks.names(256)?;
    let mut remaining = MAX_ENTRIES;
    let mut failed = more;
    for name in names {
        let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_suffix(".lock"))
            .filter(|id| valid_report_id(id))
        else {
            continue;
        };
        if recover(&root, &locks, id, &mut remaining).is_err() {
            failed = true;
        }
    }
    if failed {
        return Err("incomplete workspace cleanup".into());
    }
    Ok(())
}

fn recover(root: &Directory, locks: &Directory, id: &str, remaining: &mut usize) -> Result<()> {
    let name = CString::new(format!("{id}.lock")).map_err(|_| "invalid lock name")?;
    // SAFETY: locks owns its directory descriptor and name is one validated,
    // NUL-terminated component. No creation, following links or FIFO waits.
    let fd = unsafe {
        libc::openat(
            locks.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return match io::Error::last_os_error().kind() {
            io::ErrorKind::NotFound => Ok(()),
            _ => Err("cannot inspect run lock".into()),
        };
    }
    // SAFETY: openat returned a fresh descriptor, now owned solely by file.
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("invalid run lock".into());
    }
    // SAFETY: file remains open and holds this exclusive lock through
    // removal. A live run or concurrent sweeper makes us skip the entry.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return match io::Error::last_os_error().kind() {
            io::ErrorKind::WouldBlock => Ok(()),
            _ => Err("cannot claim run lock".into()),
        };
    }
    let work = format!(".work-{id}");
    remove(root, work.as_ref(), 0, remaining)?;
    // SAFETY: same live directory and name as openat. Never follow a link.
    if unsafe { libc::unlinkat(locks.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err("cannot remove stale lock".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::RunLock;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn only_a_writer_recovers_an_abandoned_workspace_without_following_links() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let mut live = RunLock::acquire(&store, &"a".repeat(32)).unwrap();
        let active = live.workspace(&store).unwrap();
        let id = "b".repeat(32);
        let abandoned = store.root.join(format!(".work-{id}"));
        let lock = store.root.join("locks").join(format!("{id}.lock"));
        let unrelated = store.root.join(".work-unassociated");
        fs::create_dir(&unrelated).unwrap();
        fs::write(&lock, "").unwrap();
        fs::create_dir_all(abandoned.join(".evidence-test")).unwrap();
        let outside = scratch.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("retain"), "untouched").unwrap();
        symlink(&outside, abandoned.join(".evidence-test/link")).unwrap();
        fs::set_permissions(&abandoned, fs::Permissions::from_mode(0o000)).unwrap();
        Store::open(&store.root).unwrap();
        assert!(abandoned.exists() && lock.exists());
        Store::create(&store.root).unwrap();
        assert!(!abandoned.exists() && !lock.exists());
        assert!(active.exists() && unrelated.exists());
        assert_eq!(fs::read(outside.join("retain")).unwrap(), b"untouched");
        drop(live);
        assert!(!active.exists());
    }

    #[test]
    fn a_substituted_workspace_is_refused_and_left_for_review() {
        let scratch = tempfile::tempdir().unwrap();
        let store = Store::create(&scratch.path().join("store")).unwrap();
        let id = "f".repeat(32);
        let path = store.root.join(format!(".work-{id}"));
        fs::create_dir(store.root.join("locks")).unwrap();
        let lock = store.root.join("locks").join(format!("{id}.lock"));
        fs::write(&lock, "").unwrap();
        let outside = scratch.path().join("keep");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, &path).unwrap();
        assert!(sweep(&store).is_err());
        assert!(outside.exists() && path.is_symlink() && lock.exists());
    }
}
