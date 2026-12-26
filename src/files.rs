//! Bounded reads anchored to open directories. Do not replace these with a
//! metadata check followed by a pathname open: a component can change in between.
use crate::{Result, config::relative_path};
use std::{
    ffi::{CStr, CString, OsString},
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::OpenOptionsExt,
        },
    },
    path::Path,
};

pub struct Directory(File);

impl AsRawFd for Directory {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

impl Directory {
    pub fn open(path: &Path) -> Result<Self> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map(Self)
            .map_err(|e| format!("opening directory: {e}"))
    }

    fn open_relative(&self, path: &Path, directory: bool) -> Result<File> {
        relative_path(path)?;
        let mut parent = self.0.try_clone().map_err(|e| e.to_string())?;
        let mut parts = path.components().peekable();
        while let Some(part) = parts.next() {
            let name = CString::new(part.as_os_str().as_bytes()).map_err(|_| "NUL in path")?;
            let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
            if parts.peek().is_some() || directory {
                flags |= libc::O_DIRECTORY;
            }
            // parent is a live owned descriptor; name is NUL-terminated. No
            // creation flag is used. Every component is opened without symlinks.
            let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(format!(
                    "opening declared path: {}",
                    io::Error::last_os_error()
                ));
            }
            // openat returned a new descriptor. File now exclusively owns it.
            parent = unsafe { File::from_raw_fd(fd) };
        }
        Ok(parent)
    }

    pub fn directory(&self, path: &Path) -> Result<Self> {
        self.open_relative(path, true).map(Self)
    }

    /// Keep the verified open description for a child's standard input.
    /// Every path component is resolved relative to this directory. A
    /// substituted FIFO fails the regular-file check without waiting.
    pub(crate) fn checked_input(&self, path: &Path, bytes: usize, sha256: &str) -> Result<File> {
        use std::io::Seek;
        let mut file = self.open_relative(path, false)?;
        let data = read_file(
            file.try_clone().map_err(|_| "cannot duplicate input")?,
            bytes,
        )?;
        if data.len() != bytes || crate::digest(&data) != sha256 {
            return Err("saved input changed before execution".into());
        }
        file.rewind().map_err(|_| "cannot rewind input")?;
        Ok(file)
    }

    /// Flush changes to directory entries, including exclusive publication.
    pub(crate) fn sync(&self) -> Result<()> {
        self.0
            .sync_all()
            .map_err(|_| "directory sync failed".into())
    }

    /// Allow a caller checking file ownership or mode to inspect and read
    /// the same descriptor without opening the path again.
    pub(crate) fn open_file(&self, path: &Path) -> Result<File> {
        self.open_relative(path, false)
    }

    pub fn read(&self, path: &Path, limit: usize) -> Result<Vec<u8>> {
        read_file(self.open_relative(path, false)?, limit)
    }

    /// At most `limit` bytes from the start of a regular file, and whether
    /// the file holds more. Unlike [`Directory::read`], a larger file is not
    /// an error: use this for files whose size another process decides.
    pub fn read_prefix(&self, path: &Path, limit: usize) -> Result<(Vec<u8>, bool)> {
        let file = self.open_relative(path, false)?;
        if !file.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("expected a regular file".into());
        }
        let bound = limit.checked_add(1).ok_or("file size bound overflow")?;
        let mut bytes = Vec::new();
        file.take(bound as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        let more = bytes.len() > limit;
        bytes.truncate(limit);
        Ok((bytes, more))
    }

    /// The names of at most `limit` entries of this directory, in no
    /// particular order, and whether it holds more. The directory is read
    /// through its own descriptor, so replacing the path it was opened by
    /// cannot redirect the listing.
    pub fn names(&self, limit: usize) -> Result<(Vec<OsString>, bool)> {
        // Without a way to reset errno, a failed read would pass for the end.
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        return Err("listing a directory by descriptor requires macOS or Linux".into());
        let copy = self.0.try_clone().map_err(|e| e.to_string())?.into_raw_fd();
        // `copy` is an open directory descriptor owned by nothing else. On
        // success the stream owns it until closedir; on failure it is still ours.
        let stream = unsafe { libc::fdopendir(copy) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // fdopendir failed, so `copy` was not taken over; close it here.
            drop(unsafe { File::from_raw_fd(copy) });
            return Err(format!("listing directory: {error}"));
        }
        // The duplicate shares its position with `self`; start from the top.
        // `stream` is a live directory stream until the closedir below.
        unsafe { libc::rewinddir(stream) };
        let mut names = Vec::new();
        let mut more = false;
        let outcome = loop {
            clear_errno();
            // `stream` is live. The returned entry is valid until the next
            // readdir or closedir on it, and is copied before either.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                // Null with errno unchanged is the end; otherwise a failure,
                // which must not pass for a shorter directory.
                let error = io::Error::last_os_error();
                break match error.raw_os_error() {
                    Some(0) | None => Ok(()),
                    Some(_) => Err(format!("listing directory: {error}")),
                };
            }
            // d_name is a NUL-terminated array inside the live entry.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if names.len() == limit {
                more = true;
                break Ok(());
            }
            names.push(OsString::from_vec(name.to_vec()));
        };
        // Releases the stream and the duplicate descriptor it owns.
        unsafe { libc::closedir(stream) };
        outcome.map(|()| (names, more))
    }
}

/// Reset the calling thread's `errno`, so that a null result from `readdir`
/// can be told apart: end of directory leaves it at zero.
fn clear_errno() {
    // Both functions return the address of the calling thread's errno, which
    // is valid for the life of the thread.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0
    };
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = 0
    };
}

pub fn read_file(file: File, limit: usize) -> Result<Vec<u8>> {
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(format!("expected a regular file of at most {limit} bytes"));
    }
    let bound = limit.checked_add(1).ok_or("file size bound overflow")?;
    let mut bytes = Vec::new();
    file.take(bound as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err(format!("file exceeds {limit} bytes"));
    }
    Ok(bytes)
}

/// Publish without an exists()/rename() race. Unsupported filesystems fail
/// closed; never fall back to a rename that could replace existing evidence.
pub fn rename_new(source: &Path, destination: &Path) -> Result<()> {
    let source = CString::new(source.as_os_str().as_bytes()).map_err(|_| "NUL in path")?;
    let destination =
        CString::new(destination.as_os_str().as_bytes()).map_err(|_| "NUL in path")?;
    // Both C strings are live for the call. Exclusive rename is supplied by the
    // two supported platforms and refuses an existing file, directory or link.
    #[cfg(target_os = "macos")]
    let result =
        unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    return Err("exclusive report publication requires macOS or Linux".into());
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if result != 0 {
        return Err(format!(
            "publishing without replacing existing evidence: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn case_input_is_pinned_and_rejects_nonregular_or_changed_bytes() {
        use std::os::unix::fs::symlink;
        let scratch = tempfile::tempdir().unwrap();
        let dir = Directory::open(scratch.path()).unwrap();
        let input = Path::new("input");
        let path = scratch.path().join(input);
        let open = || dir.checked_input(input, 3, &crate::digest(b"abc"));
        std::fs::write(&path, b"abc").unwrap();
        let pinned = open().unwrap();
        std::fs::rename(&path, scratch.path().join("original")).unwrap();
        std::fs::write(&path, b"def").unwrap();
        assert!(open().is_err());
        assert_eq!(read_file(pinned, 3).unwrap(), b"abc");
        std::fs::remove_file(&path).unwrap();
        symlink("original", &path).unwrap();
        assert!(open().is_err());
        std::fs::remove_file(&path).unwrap();
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a live C string in this test's private directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(open().is_err());
    }

    #[test]
    fn opened_directory_survives_rename_and_rejects_link_substitution() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("project")).unwrap();
        fs::create_dir(root.path().join("outside")).unwrap();
        fs::write(root.path().join("project/input"), b"original").unwrap();
        fs::write(root.path().join("outside/input"), b"secret").unwrap();
        let opened = Directory::open(&root.path().join("project")).unwrap();
        fs::rename(root.path().join("project"), root.path().join("moved")).unwrap();
        symlink("outside", root.path().join("project")).unwrap();
        assert_eq!(opened.read(Path::new("input"), 20).unwrap(), b"original");
        let parent = Directory::open(root.path()).unwrap();
        assert!(parent.read(Path::new("project/input"), 20).is_err());
        symlink("../outside/input", root.path().join("moved/link")).unwrap();
        assert!(opened.read(Path::new("link"), 20).is_err());
        assert!(opened.read(Path::new("../outside/input"), 20).is_err());
    }

    #[test]
    fn listing_and_prefix_reads_stay_with_the_opened_directory_and_within_bounds() {
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("logs");
        fs::create_dir(&logs).unwrap();
        let opened = Directory::open(&logs).unwrap();
        assert_eq!(opened.names(4).unwrap(), (vec![], false));
        for name in ["san.1", "san.22", "notes"] {
            fs::write(logs.join(name), name).unwrap();
        }
        let (mut names, more) = opened.names(3).unwrap();
        names.sort();
        assert_eq!(names, ["notes", "san.1", "san.22"]);
        assert!(!more);
        // A second listing starts from the top again.
        assert_eq!(opened.names(3).unwrap().0.len(), 3);
        // More entries than the bound: the bound holds and the excess is reported.
        let (names, more) = opened.names(2).unwrap();
        assert_eq!((names.len(), more), (2, true));
        assert_eq!(opened.names(0).unwrap(), (vec![], true));

        let read = |name: &str, limit| opened.read_prefix(Path::new(name), limit);
        assert_eq!(read("san.22", 10).unwrap(), (b"san.22".to_vec(), false));
        assert_eq!(read("san.22", 6).unwrap(), (b"san.22".to_vec(), false));
        assert_eq!(read("san.22", 3).unwrap(), (b"san".to_vec(), true));
        assert_eq!(read("san.22", 0).unwrap(), (Vec::new(), true));
        // A link, a directory and a FIFO are refused, and none of them blocks.
        symlink("san.1", logs.join("san.3")).unwrap();
        fs::create_dir(logs.join("san.4")).unwrap();
        let fifo = CString::new(logs.join("san.5").as_os_str().as_bytes()).unwrap();
        // `fifo` is a NUL-terminated path inside the test's own directory.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for name in ["san.3", "san.4", "san.5", "absent", "../logs/san.1"] {
            assert!(read(name, 10).is_err(), "{name}");
        }

        // The listing follows the opened directory, not the path it had.
        fs::rename(&logs, root.path().join("moved")).unwrap();
        fs::create_dir(&logs).unwrap();
        fs::write(logs.join("planted"), b"x").unwrap();
        let (names, more) = opened.names(16).unwrap();
        assert_eq!((names.len(), more), (6, false));
        assert!(!names.iter().any(|name| name == "planted"));
    }

    #[test]
    fn publication_does_not_replace_even_an_empty_directory_or_dangling_link() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("staging");
        let destination = root.path().join("saved");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("evidence"), b"new").unwrap();
        fs::create_dir(&destination).unwrap();
        assert!(rename_new(&source, &destination).is_err());
        assert!(!destination.join("evidence").exists());
        fs::remove_dir(&destination).unwrap();
        symlink("missing", &destination).unwrap();
        assert!(rename_new(&source, &destination).is_err());
        fs::remove_file(&destination).unwrap();
        rename_new(&source, &destination).unwrap();
        assert_eq!(fs::read(destination.join("evidence")).unwrap(), b"new");
    }
}
