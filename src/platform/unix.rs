//! Unix backend. Paths are walked through no-follow directory descriptors, and private files are
//! owned by the effective user with exact modes. Linux and Android keep the original system calls.
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::ops::RangeInclusive;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::Open;

/// Inherited descriptor number named on the command line or in supervisor configuration.
pub(crate) type Descriptor = i32;
/// Connected local stream between the owner, the supervisor and MCP frontends.
pub(crate) type Stream = UnixStream;

/// Fixed absolute curl location. Never resolved through PATH.
#[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd"))]
pub(crate) const CURL: &str = "/usr/local/bin/curl";
#[cfg(target_os = "netbsd")]
pub(crate) const CURL: &str = "/usr/pkg/bin/curl";
#[cfg(target_os = "android")]
pub(crate) const CURL: &str = "/system/bin/curl";
#[cfg(not(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd",
    target_os = "netbsd", target_os = "android")))]
pub(crate) const CURL: &str = "/usr/bin/curl";
pub(crate) const NULL_DEVICE: &str = "/dev/null";

const DIRECTORY: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

fn invalid() -> io::Error { io::Error::from(io::ErrorKind::InvalidInput) }
fn denied() -> io::Error { io::Error::from(io::ErrorKind::PermissionDenied) }
fn cstring(bytes: &[u8]) -> io::Result<CString> { CString::new(bytes).map_err(|_| invalid()) }
fn effective_user() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn open_root() -> io::Result<File> {
    // SAFETY: a valid NUL-terminated path is passed; ownership of a successful FD is transferred once.
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: open returned an owned live descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_directory_at(dir: &File, name: &OsStr) -> io::Result<File> {
    let name = cstring(name.as_bytes())?;
    // SAFETY: dir is live, flags require a directory, and name is NUL terminated.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), DIRECTORY) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: openat returned an owned live descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

struct Node { socket: bool, mode: u32, user: u32, identity: (u64, u64) }

fn node(stat: &libc::stat) -> Node {
    // Field widths differ per system. Every one fits the widened type.
    #[allow(clippy::unnecessary_cast)]
    Node {
        socket: stat.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFSOCK as u32,
        mode: stat.st_mode as u32 & 0o7777,
        user: stat.st_uid as u32,
        identity: (stat.st_dev as u64, stat.st_ino as u64),
    }
}

fn descriptor_node(fd: RawFd) -> io::Result<Node> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat is a valid output allocation; fstat initializes it on success.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: successful fstat initialized the complete structure.
    Ok(node(&unsafe { stat.assume_init() }))
}

/// Private directory: every ancestor opened without following symlinks, owned by the effective
/// user, mode exactly 0700. All names are resolved relative to this descriptor.
pub(crate) struct Dir(File);

impl Dir {
    pub(crate) fn open_private(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() { return Err(invalid()); }
        let mut dir = open_root()?;
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => dir = open_directory_at(&dir, name)?,
                _ => return Err(invalid()),
            }
        }
        let m = dir.metadata()?;
        if m.uid() != effective_user() || m.mode() & 0o7777 != 0o700 { return Err(denied()); }
        Ok(Self(dir))
    }

    /// Opens the private parent of `path` and returns it with the final UTF-8 name.
    pub(crate) fn open_parent(path: &Path) -> io::Result<(Self, String)> {
        if !path.is_absolute() || path.to_str().is_none() { return Err(invalid()); }
        let name = match path.components().next_back() {
            Some(Component::Normal(name)) => name.to_str().ok_or_else(invalid)?.to_owned(),
            _ => return Err(invalid()),
        };
        cstring(name.as_bytes())?;
        Ok((Self::open_private(path.parent().ok_or_else(invalid)?)?, name))
    }

    /// Regular single-link file owned by the effective user with mode exactly 0600.
    pub(crate) fn open_file(&self, name: &str, open: Open) -> io::Result<File> {
        let flags = match open {
            Open::Read => libc::O_RDONLY,
            Open::CreateNew => libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            Open::CreateNewReadOnly => libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL,
            Open::Lock => libc::O_RDWR | libc::O_CREAT,
        };
        let name = cstring(name.as_bytes())?;
        // SAFETY: directory FD and C string are live. Mode is supplied for O_CREAT; no symlinks are followed.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, 0o600 as libc::c_uint) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: openat returned a unique owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != effective_user() || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
            return Err(denied());
        }
        Ok(file)
    }

    fn node(&self, name: &CStr) -> io::Result<Node> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: valid output allocation, directory and C string; fstatat initializes stat on success.
        if unsafe { libc::fstatat(self.0.as_raw_fd(), name.as_ptr(), stat.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatat initialized stat.
        Ok(node(&unsafe { stat.assume_init() }))
    }

    /// True when any entry has this name, including a symlink or an unreadable file.
    pub(crate) fn exists(&self, name: &str) -> io::Result<bool> {
        match self.node(&cstring(name.as_bytes())?) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn unlink(&self, name: &str) -> io::Result<()> {
        let name = cstring(name.as_bytes())?;
        // SAFETY: live directory FD and NUL-terminated relative name, no output pointers.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } < 0 {
            Err(io::Error::last_os_error())
        } else { Ok(()) }
    }

    /// Atomic rename inside this directory. `create_only` refuses to replace an existing name.
    pub(crate) fn rename(&self, from: &str, to: &str, create_only: bool) -> io::Result<()> {
        let from = cstring(from.as_bytes())?;
        let to = cstring(to.as_bytes())?;
        self.rename_at(&from, &to, create_only)
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn rename_at(&self, from: &CStr, to: &CStr, create_only: bool) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
        // SAFETY: both relative names and their common directory FD are valid for the syscall.
        let rc = unsafe { libc::renameat2(fd, from.as_ptr(), fd, to.as_ptr(),
            if create_only { libc::RENAME_NOREPLACE } else { 0 }) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Other Linux C libraries have no wrapper. The same system call is made directly.
    #[cfg(any(all(target_os = "linux", not(target_env = "gnu")), target_os = "android"))]
    fn rename_at(&self, from: &CStr, to: &CStr, create_only: bool) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
        let flags = if create_only { libc::RENAME_NOREPLACE as libc::c_uint } else { 0 };
        // SAFETY: both relative names and their common directory FD are valid for the syscall.
        let rc = unsafe { libc::syscall(libc::SYS_renameat2, fd, from.as_ptr(), fd, to.as_ptr(), flags) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    #[cfg(target_vendor = "apple")]
    fn rename_at(&self, from: &CStr, to: &CStr, create_only: bool) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
        // SAFETY: both relative names and their common directory FD are valid for the call.
        let rc = unsafe {
            if create_only { libc::renameatx_np(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_EXCL) }
            else { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) }
        };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// No atomic no-replace rename here. The caller holds the exclusive owner lock and the
    /// directory is private, so only a same-user process ignoring the lock could race the check.
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn rename_at(&self, from: &CStr, to: &CStr, create_only: bool) -> io::Result<()> {
        if create_only {
            match self.node(to) {
                Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let fd = self.0.as_raw_fd();
        // SAFETY: both relative names and their common directory FD are valid for the call.
        if unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) } < 0 {
            Err(io::Error::last_os_error())
        } else { Ok(()) }
    }

    /// Flushes directory entries, making a completed rename or unlink durable.
    pub(crate) fn sync(&self) -> io::Result<()> { self.0.sync_all() }

    /// Takes the advisory whole-file lock without waiting. `WouldBlock` means another owner holds it.
    pub(crate) fn lock_exclusive(&self, file: &File) -> io::Result<()> {
        // SAFETY: flock takes a live descriptor and integer flags.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            Err(io::Error::last_os_error())
        } else { Ok(()) }
    }

    /// True when `name` is a socket owned by the effective user with mode exactly 0600.
    pub(crate) fn private_socket(&self, name: &str) -> io::Result<bool> {
        let node = self.node(&cstring(name.as_bytes())?)?;
        Ok(node.socket && node.mode == 0o600 && node.user == effective_user())
    }

    /// Linux addresses the socket through this descriptor, so a swapped ancestor cannot redirect it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn socket_path(&self, _path: &Path, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}/{}", self.0.as_raw_fd(), name))
    }

    /// Other systems have no descriptor-relative socket address. The path is used directly and the
    /// result is checked through this descriptor: a bind must appear here, a peer must be this user.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn socket_path(&self, path: &Path, _name: &str) -> PathBuf { path.to_path_buf() }

    /// Connects to the socket `name` in this directory, which `path` also names, within `timeout`.
    pub(crate) fn connect(&self, path: &Path, name: &str, timeout: Duration) -> io::Result<Stream> {
        let target = self.socket_path(path, name);
        let bytes = target.as_os_str().as_bytes();
        // SAFETY: zero is a valid sockaddr_un representation before filling the family and path.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if bytes.len() >= address.sun_path.len() { return Err(invalid()); }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (target, source) in address.sun_path.iter_mut().zip(bytes) { *target = *source as libc::c_char; }
        let stream = nonblocking_socket()?;
        let fd = stream.as_raw_fd();
        // SAFETY: address is a valid initialized sockaddr_un of the supplied size.
        let result = unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t) };
        if result < 0 {
            if io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) { return Err(denied()); }
            let deadline = Instant::now() + timeout;
            loop {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else { return Err(denied()); };
                if remaining.is_zero() { return Err(denied()); }
                let timeout_ms = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX).max(1);
                let mut interest = [Interest::write(Some(Pollable(fd)))];
                match wait(&mut interest, timeout_ms) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) | Ok(0) => return Err(denied()),
                    Ok(_) => break,
                }
            }
            if stream.take_error()?.is_some() { return Err(denied()); }
        }
        Ok(stream)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn nonblocking_socket() -> io::Result<UnixStream> {
    // SAFETY: socket has no pointer parameters and returns a fresh descriptor.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: fd is a fresh AF_UNIX stream descriptor.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn nonblocking_socket() -> io::Result<UnixStream> {
    // SAFETY: socket has no pointer parameters and returns a fresh descriptor.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: fd is a fresh AF_UNIX stream descriptor.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    nonblocking_cloexec(&stream)?;
    Ok(stream)
}

/// Private listening socket. Binding is exclusive and never removes an existing path.
pub(crate) struct Listener {
    socket: UnixListener,
    directory: Dir,
    name: CString,
    identity: (u64, u64),
}

impl Listener {
    pub(crate) fn bind(path: &Path, backlog: usize) -> io::Result<Self> {
        let (directory, name) = Dir::open_parent(path)?;
        let target = directory.socket_path(path, &name);
        let name = cstring(name.as_bytes())?;
        // bind is exclusive and never removes an existing path, including dangling symlinks.
        // SAFETY: umask changes this single-threaded process only and has no pointer arguments.
        let mask = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(target);
        // SAFETY: restores the previous mask; no pointer arguments.
        unsafe { libc::umask(mask); }
        let socket = bound?;
        let node = directory.node(&name)?;
        let listener = Self { socket, directory, name, identity: node.identity };
        if !node.socket || node.mode != 0o600 || node.user != effective_user() { return Err(denied()); }
        // SAFETY: listen changes the backlog of this owned socket, without pointer arguments.
        if unsafe { libc::listen(listener.socket.as_raw_fd(), i32::try_from(backlog).map_err(|_| invalid())?) } < 0 {
            return Err(io::Error::last_os_error());
        }
        listener.socket.set_nonblocking(true)?;
        claim(listener.socket.as_raw_fd())?;
        Ok(listener)
    }

    /// Nonblocking. The accepted stream still needs `claim_stream` and `peer_is_owner`.
    pub(crate) fn accept(&self) -> io::Result<Stream> { self.socket.accept().map(|(stream, _)| stream) }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Ok(node) = self.directory.node(&self.name) {
            if node.identity == self.identity && node.socket {
                // SAFETY: unlinkat is scoped to our retained parent and verified socket inode. No directories are removed.
                unsafe { libc::unlinkat(self.directory.0.as_raw_fd(), self.name.as_ptr(), 0); }
            }
        }
    }
}

/// True only when the connected peer runs as this process's effective user.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn peer_is_owner(stream: &Stream) -> bool {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and size are valid output allocations for SO_PEERCRED.
    if unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
        cred.as_mut_ptr().cast(), &mut size) } < 0 { return false; }
    // SAFETY: successful SO_PEERCRED initialized cred.
    size as usize == std::mem::size_of::<libc::ucred>() && unsafe { cred.assume_init().uid } == effective_user()
}

#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "dragonfly",
    target_os = "netbsd", target_os = "openbsd"))]
pub(crate) fn peer_is_owner(stream: &Stream) -> bool {
    let (mut user, mut group): (libc::uid_t, libc::gid_t) = (libc::uid_t::MAX, libc::gid_t::MAX);
    // SAFETY: user and group are valid output allocations for a live socket.
    unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) == 0 && user == libc::geteuid() }
}

#[cfg(any(target_os = "illumos", target_os = "solaris"))]
pub(crate) fn peer_is_owner(stream: &Stream) -> bool {
    let mut cred: *mut libc::ucred_t = std::ptr::null_mut();
    // SAFETY: cred is a valid output pointer; a successful call allocates it and it is freed once.
    unsafe {
        if libc::getpeerucred(stream.as_raw_fd(), &mut cred) != 0 || cred.is_null() { return false; }
        let user = libc::ucred_geteuid(cred);
        libc::ucred_free(cred);
        user == libc::geteuid()
    }
}

/// No known peer-credential call: every peer is refused.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple", target_os = "freebsd",
    target_os = "dragonfly", target_os = "netbsd", target_os = "openbsd", target_os = "illumos",
    target_os = "solaris")))]
pub(crate) fn peer_is_owner(_stream: &Stream) -> bool { false }

/// One read that never blocks, whatever the stream's blocking mode. `WouldBlock` means no data yet.
pub(crate) fn receive_nonblocking(stream: &Stream, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buffer is a valid writable slice of the supplied length on a live socket fd.
    let count = unsafe { libc::recv(stream.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), libc::MSG_DONTWAIT) };
    if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
}

/// One read bounded by `timeout`. `Ok(0)` is end of stream; `TimedOut` or `WouldBlock` means nothing arrived.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn read_timeout(stream: &mut Stream, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
    stream.set_read_timeout(Some(timeout))?;
    stream.read(buffer)
}

/// One write bounded by `timeout`. It may accept only part of `bytes`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn write_timeout(stream: &mut Stream, bytes: &[u8], timeout: Duration) -> io::Result<usize> {
    use std::io::Write;
    stream.set_write_timeout(Some(timeout))?;
    stream.write(bytes)
}

/// Some systems reject a socket timeout change once the peer has closed, which would lose a reply
/// sent just before the close, and may block a send despite MSG_DONTWAIT. There the stream stays
/// nonblocking (see `configure_stream`) and each transfer waits for readiness up to the deadline.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn transfer_timeout(stream: &Stream, write: bool, timeout: Duration,
    mut transfer: impl FnMut() -> io::Result<usize>) -> io::Result<usize> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Err(io::Error::from(io::ErrorKind::TimedOut)); }
        let target = Some(Pollable(stream.as_raw_fd()));
        let mut interest = [if write { Interest::write(target) } else { Interest::read(target) }];
        if wait(&mut interest, i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX).max(1))? == 0 { continue; }
        match transfer() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn read_timeout(stream: &mut Stream, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
    let mut reader = &*stream;
    transfer_timeout(stream, false, timeout, || reader.read(buffer))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn write_timeout(stream: &mut Stream, bytes: &[u8], timeout: Duration) -> io::Result<usize> {
    use std::io::Write;
    let mut writer = &*stream;
    transfer_timeout(stream, true, timeout, || writer.write(bytes))
}

/// Puts a stream in the blocking mode `read_timeout` and `write_timeout` expect on this system.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn configure_stream(stream: &Stream) -> io::Result<()> { stream.set_nonblocking(false) }

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn configure_stream(stream: &Stream) -> io::Result<()> { stream.set_nonblocking(true) }

/// Checks a live inherited descriptor above stdio and keeps it out of child processes.
pub(crate) fn claim(fd: Descriptor) -> io::Result<()> {
    // SAFETY: F_GETFD has no pointer arguments and cannot transfer descriptor ownership.
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 { return Err(invalid()); }
    // SAFETY: the previous check established a live descriptor in this single-threaded entrypoint.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 { return Err(invalid()); }
    Ok(())
}

pub(crate) fn claim_stream(stream: &Stream) -> io::Result<()> { claim(stream.as_raw_fd()) }

/// Takes ownership of an inherited descriptor and reads it to the end. Over `limit` bytes is an error.
pub(crate) fn read_descriptor(fd: Descriptor, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    claim(fd)?;
    // SAFETY: the supervisor transfers this validated unique descriptor to the broker.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit.min(65_536) + 1));
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit { return Err(invalid()); }
    Ok(bytes)
}

fn close_all(descriptors: impl IntoIterator<Item = RawFd>) -> io::Result<()> {
    for fd in descriptors {
        // SAFETY: closing an integer descriptor has no memory-safety preconditions.
        if unsafe { libc::close(fd) } < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Lists this process's descriptors from a kernel directory that is complete on this system.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn open_descriptors() -> io::Result<Vec<RawFd>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const LISTING: &str = "/proc/self/fd";
    #[cfg(target_vendor = "apple")]
    const LISTING: &str = "/dev/fd";
    let mut descriptors = Vec::new();
    for entry in std::fs::read_dir(LISTING)? {
        descriptors.push(entry?.file_name().to_str().ok_or_else(invalid)?.parse().map_err(|_| invalid())?);
    }
    // The listing's own descriptor is gone now. Closing its number again reports EBADF, which is accepted.
    Ok(descriptors)
}

/// Closes every descriptor above stdio that is not in `keep`.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) fn close_unlisted(keep: &BTreeSet<Descriptor>) -> io::Result<()> {
    close_all(open_descriptors()?.into_iter().filter(|fd| *fd > 2 && !keep.contains(fd)))
}

/// These systems close everything above the highest kept descriptor in one call.
#[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "netbsd", target_os = "openbsd"))]
pub(crate) fn close_unlisted(keep: &BTreeSet<Descriptor>) -> io::Result<()> {
    let highest = keep.iter().next_back().copied().unwrap_or(2).max(2);
    let above = highest.checked_add(1).ok_or_else(invalid)?;
    // SAFETY: closefrom takes an integer bound and has no memory-safety preconditions.
    unsafe { libc::closefrom(above); }
    close_all((3..=highest).filter(|fd| !keep.contains(fd)))
}

/// Any other Unix: close every possible number. A limit too large to sweep is refused.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple", target_os = "freebsd",
    target_os = "dragonfly", target_os = "netbsd", target_os = "openbsd")))]
pub(crate) fn close_unlisted(keep: &BTreeSet<Descriptor>) -> io::Result<()> {
    let limit = descriptor_limit().filter(|limit| *limit <= 1 << 20).ok_or_else(invalid)?;
    close_all((3..limit).filter(|fd| !keep.contains(fd)))
}

/// Soft limit on descriptor numbers, when it is finite and fits a descriptor.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn descriptor_limit() -> Option<RawFd> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: limit is a valid output allocation.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } < 0 { return None; }
    RawFd::try_from(limit.rlim_cur).ok()
}

/// Adopts an inherited connected Unix stream socket.
pub(crate) fn stream_from_descriptor(fd: Descriptor) -> io::Result<Stream> {
    claim(fd)?;
    if !unix_stream_socket(fd) { return Err(invalid()); }
    // SAFETY: fd is an exclusively transferred, validated AF_UNIX stream descriptor.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    stream.peer_addr()?;
    Ok(stream)
}

fn socket_option(fd: RawFd, option: libc::c_int) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: value and size are valid output allocations for the specified integer socket option.
    let result = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, option, (&mut value as *mut libc::c_int).cast(), &mut size) };
    (result == 0).then_some(value)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unix_stream_socket(fd: RawFd) -> bool {
    socket_option(fd, libc::SO_DOMAIN) == Some(libc::AF_UNIX)
        && socket_option(fd, libc::SO_TYPE) == Some(libc::SOCK_STREAM)
}

/// SO_DOMAIN is not universal. The bound address family is read instead.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn unix_stream_socket(fd: RawFd) -> bool {
    // SAFETY: zero is a valid sockaddr_storage; address and size are valid output allocations.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&address) as libc::socklen_t;
    // SAFETY: as above; getsockname writes at most `size` bytes.
    if unsafe { libc::getsockname(fd, (&mut address as *mut libc::sockaddr_storage).cast(), &mut size) } < 0 {
        return false;
    }
    // An unnamed socket may report a zero-length address, leaving the zeroed family in place.
    size as usize >= std::mem::offset_of!(libc::sockaddr_storage, ss_family)
        + std::mem::size_of::<libc::sa_family_t>()
        && address.ss_family as libc::c_int == libc::AF_UNIX
        && socket_option(fd, libc::SO_TYPE) == Some(libc::SOCK_STREAM)
}

/// Rejects a descriptor that is a socket or aliases any of `others` by (device, inode).
/// Regular files (including unlinked temp files) and pipes remain acceptable.
pub(crate) fn reject_socket_alias(fd: Descriptor, others: &[Descriptor]) -> io::Result<()> {
    let node = descriptor_node(fd)?;
    if node.socket { return Err(invalid()); }
    for other in others {
        if descriptor_node(*other)?.identity == node.identity { return Err(invalid()); }
    }
    Ok(())
}

/// Every descriptor must be a socket and no two may refer to the same one.
pub(crate) fn distinct_sockets(descriptors: impl Iterator<Item = Descriptor>) -> io::Result<()> {
    let mut identities = BTreeSet::new();
    for fd in descriptors {
        let node = descriptor_node(fd)?;
        if !node.socket || !identities.insert(node.identity) { return Err(invalid()); }
    }
    Ok(())
}

/// Adopts an inherited output for a backup: private, writable, new and not one of the inputs.
pub(crate) fn output_file(fd: Descriptor, inputs: &[Descriptor]) -> io::Result<File> {
    claim(fd)?;
    // SAFETY: the caller transferred this already-validated, unique live descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    // SAFETY: F_GETFL has no pointer arguments.
    let access = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    // An unnamed pipe has no links and no path, so its reported mode bits grant nothing.
    let unnamed_pipe = m.file_type().is_fifo() && m.nlink() == 0;
    if access < 0 || access & libc::O_ACCMODE == libc::O_RDONLY || m.uid() != effective_user()
        || (!unnamed_pipe && m.mode() & 0o077 != 0) || m.nlink() > 1 { return Err(invalid()); }
    if m.is_file() {
        // A caller opens a new private output. Never truncate or append to an existing payload.
        // SAFETY: lseek has no pointer arguments.
        if m.len() != 0 || unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) } != 0 {
            return Err(invalid());
        }
    } else if !m.file_type().is_fifo() { return Err(invalid()); }
    for input in inputs {
        if descriptor_node(*input)?.identity == (m.dev(), m.ino()) { return Err(invalid()); }
    }
    Ok(file)
}

/// Blocks privilege gain and memory inspection of this process as far as the system allows.
/// A call the system supports must succeed. What a system lacks is listed in the threat model.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn harden() -> io::Result<()> {
    // SAFETY: prctl integer options do not dereference pointers; limits affect this child only.
    let hardened = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
        && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 };
    if hardened { Ok(()) } else { Err(denied()) }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn harden() -> io::Result<()> {
    no_core_dump()?;
    deny_tracing()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn no_core_dump() -> io::Result<()> {
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: limit is a valid initialized structure; the call affects this process only.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(target_os = "macos")]
fn deny_tracing() -> io::Result<()> {
    // SAFETY: PT_DENY_ATTACH ignores the pid, address and data arguments.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } < 0 {
        Err(io::Error::last_os_error())
    } else { Ok(()) }
}

#[cfg(target_os = "freebsd")]
fn deny_tracing() -> io::Result<()> {
    let mut disable: libc::c_int = libc::PROC_TRACE_CTL_DISABLE;
    // SAFETY: disable is a valid integer argument for PROC_TRACE_CTL on this process.
    if unsafe { libc::procctl(libc::P_PID, libc::getpid() as libc::id_t, libc::PROC_TRACE_CTL,
        (&mut disable as *mut libc::c_int).cast()) } < 0 {
        Err(io::Error::last_os_error())
    } else { Ok(()) }
}

/// No per-process switch on this system. Core dumps are still disabled.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd")))]
fn deny_tracing() -> io::Result<()> { Ok(()) }

/// Highest descriptor to mark close-on-exec in a child, measured before the fork.
#[cfg(any(target_os = "android", target_vendor = "apple"))]
fn child_sweep_bound() -> io::Result<RawFd> {
    Ok(open_descriptors()?.into_iter().max().unwrap_or(2))
}

/// Everything this process opens is already close-on-exec; the sweep is a second barrier.
/// It is bounded so a very large descriptor limit cannot stall each launch.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn child_sweep_bound() -> io::Result<RawFd> {
    Ok(descriptor_limit().unwrap_or(RawFd::MAX).min(1 << 16) - 1)
}

/// Confines the private consumer child: no inherited descriptors, no core dump, and where the
/// system supports it, no privilege gain and death with its parent. Runs between fork and exec.
pub(crate) fn harden_child(command: &mut Command) -> io::Result<()> {
    // SAFETY: getpid has no arguments or memory-safety preconditions.
    let owner_pid = unsafe { libc::getpid() };
    #[cfg(not(target_os = "linux"))]
    let sweep_bound = child_sweep_bound()?;
    // SAFETY: the child closure only invokes async-signal-safe system calls. Marking all
    // extra descriptors CLOEXEC also preserves Rust's private exec-error pipe until exec.
    unsafe {
        command.pre_exec(move || {
            #[cfg(target_os = "linux")]
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(not(target_os = "linux"))]
            for fd in 3..=sweep_bound {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
            }
            let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) < 0 {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                || libc::getppid() != owner_pid
            {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            #[cfg(target_os = "freebsd")]
            {
                let mut signal: libc::c_int = libc::SIGKILL;
                if libc::procctl(libc::P_PID, 0, libc::PROC_PDEATHSIG_CTL, (&mut signal as *mut libc::c_int).cast()) < 0
                    || libc::getppid() != owner_pid
                {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
            }
            // Elsewhere there is no parent-death signal. A parent that already exited is still refused.
            #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
            if libc::getppid() != owner_pid {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        });
    }
    Ok(())
}

/// Makes a pipe or socket end nonblocking and keeps it out of child processes.
pub(crate) fn nonblocking_cloexec<T: AsFd>(target: &T) -> io::Result<()> {
    let fd = target.as_fd().as_raw_fd();
    // SAFETY: these fcntl commands only inspect/set flags on this live owned descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0
            || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
            || libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Something `wait` can watch. It does not keep the underlying object open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pollable(RawFd);

impl Pollable {
    pub(crate) fn of<T: AsFd>(target: &T) -> Self { Self(target.as_fd().as_raw_fd()) }
    pub(crate) fn listener(listener: &Listener) -> Self { Self(listener.socket.as_raw_fd()) }
    pub(crate) fn stdout() -> Self { Self(1) }
}

/// One slot for `wait`. A slot without a target is ignored and never reports an event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Interest { target: Option<Pollable>, events: libc::c_short, returned: libc::c_short }

impl Interest {
    pub(crate) fn read(target: Option<Pollable>) -> Self { Self { target, events: libc::POLLIN, returned: 0 } }
    pub(crate) fn write(target: Option<Pollable>) -> Self { Self { target, events: libc::POLLOUT, returned: 0 } }
    /// Any event, including hangup and error.
    pub(crate) fn signaled(&self) -> bool { self.returned != 0 }
    pub(crate) fn readable(&self) -> bool { self.returned & libc::POLLIN != 0 }
}

/// Waits up to `timeout_ms` and returns how many slots have an event. A signal reports `Interrupted`.
pub(crate) fn wait(interests: &mut [Interest], timeout_ms: i32) -> io::Result<usize> {
    let mut polls: Vec<libc::pollfd> = interests.iter()
        .map(|interest| libc::pollfd { fd: interest.target.map_or(-1, |target| target.0), events: interest.events, revents: 0 })
        .collect();
    // SAFETY: polls is an initialized contiguous allocation of the supplied count.
    let ready = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, timeout_ms) };
    if ready < 0 { return Err(io::Error::last_os_error()); }
    for (interest, poll) in interests.iter_mut().zip(&polls) { interest.returned = poll.revents; }
    Ok(ready as usize)
}

/// Takes exclusive ownership of standard input. Call once, and never use the stdio singleton.
pub(crate) fn stdin_file() -> File {
    // SAFETY: the calling command exclusively owns its stdin.
    unsafe { File::from_raw_fd(0) }
}

/// Nonblocking writes let the caller enforce its own stdout deadline.
pub(crate) fn stdout_nonblocking() -> io::Result<()> {
    // SAFETY: fcntl has no pointer arguments.
    let flags = unsafe { libc::fcntl(1, libc::F_GETFL) };
    // SAFETY: as above.
    if flags < 0 || unsafe { libc::fcntl(1, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// One unbuffered write to standard output. `WouldBlock` and `Interrupted` are retryable.
pub(crate) fn write_stdout(bytes: &[u8]) -> io::Result<usize> {
    // SAFETY: the slice is live for the duration of write.
    let count = unsafe { libc::write(1, bytes.as_ptr().cast(), bytes.len()) };
    if count < 0 { Err(io::Error::last_os_error()) } else { Ok(count as usize) }
}

fn trusted_owner(user: u32) -> bool { user == 0 || user == effective_user() }

fn check_trusted_directory(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        return Err(denied());
    }
    Ok(())
}

/// A file only root or this user can replace: each directory from the root and the file itself
/// is opened without following symlinks, owned by root or this user, and not group/world writable.
pub(crate) fn trusted_file(path: &Path, sizes: RangeInclusive<u64>) -> io::Result<()> {
    let components: Vec<_> = path.components().collect();
    let Some((Component::RootDir, rest)) = components.split_first() else { return Err(invalid()); };
    let Some((Component::Normal(name), directories)) = rest.split_last() else { return Err(invalid()); };
    if directories.iter().any(|component| !matches!(component, Component::Normal(_))) { return Err(invalid()); }
    let root = open_root()?;
    check_trusted_directory(&root)?;
    trusted_file_from(root, directories, name, sizes)
}

/// As `trusted_file`, starting from an already trusted directory.
pub(crate) fn trusted_file_from(mut dir: File, directories: &[Component<'_>], name: &OsStr,
    sizes: RangeInclusive<u64>) -> io::Result<()> {
    for &component in directories {
        let Component::Normal(name) = component else { return Err(invalid()); };
        dir = open_directory_at(&dir, name)?;
        check_trusted_directory(&dir)?;
    }
    let name = cstring(name.as_bytes())?;
    // O_NONBLOCK prevents a malicious FIFO from blocking before the regular-file check.
    // SAFETY: dir and name remain live; openat returns a fresh owned descriptor on success.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: fd is a fresh owned descriptor returned by openat.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0
        || !sizes.contains(&metadata.len())
    {
        return Err(denied());
    }
    Ok(())
}

/// Test fixtures. They build the private directories and channels the runtime requires.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Mode-0700 temporary directory under a symlink-free path, as the no-follow walk requires.
    pub(crate) fn private_directory() -> tempfile::TempDir {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        set_mode(dir.path(), 0o700);
        dir
    }

    pub(crate) fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn mode(path: &Path) -> u32 { std::fs::metadata(path).unwrap().mode() & 0o7777 }

    pub(crate) fn symlink(original: impl AsRef<Path>, link: impl AsRef<Path>) {
        std::os::unix::fs::symlink(original, link).unwrap();
    }

    pub(crate) fn stream_pair() -> (Stream, Stream) { UnixStream::pair().unwrap() }

    /// Read end, write end.
    pub(crate) fn pipe() -> (File, File) {
        let (reader, writer) = std::io::pipe().unwrap();
        (File::from(std::os::fd::OwnedFd::from(reader)), File::from(std::os::fd::OwnedFd::from(writer)))
    }

    /// No-follow handle on an existing directory, as the anchor for `trusted_file_from`.
    pub(crate) fn open_directory(path: &Path) -> File {
        let path = cstring(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is NUL-terminated; open returns a fresh owned descriptor on success.
        let fd = unsafe { libc::open(path.as_ptr(), DIRECTORY) };
        assert!(fd >= 0);
        // SAFETY: fd is a fresh owned descriptor returned by open.
        unsafe { File::from_raw_fd(fd) }
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::{mode, pipe, private_directory, stream_pair, symlink};
    use super::*;
    use std::io::Write;

    #[test]
    fn create_only_rename_never_replaces_an_existing_name() {
        let temp = private_directory();
        let dir = Dir::open_private(temp.path()).unwrap();
        for name in ["first", "second"] { drop(dir.open_file(name, Open::CreateNew).unwrap()); }
        assert_eq!(dir.rename("first", "second", true).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(dir.exists("first").unwrap() && dir.exists("second").unwrap());
        dir.rename("first", "third", true).unwrap();
        assert!(!dir.exists("first").unwrap() && dir.exists("third").unwrap());
        dir.rename("third", "second", false).unwrap();
        assert!(!dir.exists("third").unwrap() && dir.exists("second").unwrap());
        dir.sync().unwrap();
    }

    #[test]
    fn owner_lock_excludes_a_second_holder() {
        let temp = private_directory();
        let dir = Dir::open_private(temp.path()).unwrap();
        let first = dir.open_file("owner.lock", Open::Lock).unwrap();
        dir.lock_exclusive(&first).unwrap();
        let second = dir.open_file("owner.lock", Open::Lock).unwrap();
        assert_eq!(dir.lock_exclusive(&second).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(first);
        dir.lock_exclusive(&second).unwrap();
    }

    #[test]
    fn private_listener_is_exclusive_owner_only_and_removed_on_drop() {
        let temp = private_directory();
        let path = temp.path().join("bridge.sock");
        let listener = Listener::bind(&path, 4).unwrap();
        assert_eq!(mode(&path), 0o600);
        // A second bind fails and must leave the live socket in place.
        assert!(Listener::bind(&path, 4).is_err());
        let (dir, name) = Dir::open_parent(&path).unwrap();
        assert!(dir.private_socket(&name).unwrap());
        drop(dir.open_file("regular", Open::CreateNew).unwrap());
        assert!(!dir.private_socket("regular").unwrap());
        let client = dir.connect(&path, &name, Duration::from_secs(1)).unwrap();
        let mut interest = [Interest::read(Some(Pollable::listener(&listener)))];
        assert_eq!(wait(&mut interest, 1000).unwrap(), 1);
        assert!(interest[0].readable());
        let server = listener.accept().unwrap();
        claim_stream(&server).unwrap();
        assert!(peer_is_owner(&client) && peer_is_owner(&server));
        assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);

        let elsewhere = private_directory();
        let alias = elsewhere.path().join("alias");
        symlink(temp.path(), &alias);
        assert!(Dir::open_parent(&alias.join("bridge.sock")).is_err());
        assert!(Listener::bind(&alias.join("other.sock"), 4).is_err());

        drop(listener);
        assert!(!dir.exists(&name).unwrap());
    }

    #[test]
    fn inherited_descriptors_must_be_distinct_unix_stream_sockets() {
        let (a, b) = stream_pair();
        let (reader, _writer) = pipe();
        distinct_sockets([a.as_raw_fd(), b.as_raw_fd()].into_iter()).unwrap();
        let duplicate = a.try_clone().unwrap();
        assert!(distinct_sockets([a.as_raw_fd(), duplicate.as_raw_fd()].into_iter()).is_err());
        assert!(distinct_sockets([a.as_raw_fd(), reader.as_raw_fd()].into_iter()).is_err());
        assert!(unix_stream_socket(a.as_raw_fd()) && unix_stream_socket(b.as_raw_fd()));
        assert!(!unix_stream_socket(reader.as_raw_fd()));
        let datagram = std::os::unix::net::UnixDatagram::unbound().unwrap();
        assert!(!unix_stream_socket(datagram.as_raw_fd()));
        let internet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(!unix_stream_socket(internet.as_raw_fd()));
        assert!(claim(0).is_err() && claim(2).is_err() && claim(-1).is_err());
    }

    #[test]
    fn bounded_transfers_time_out_and_keep_a_reply_sent_just_before_close() {
        let (mut local, mut peer) = stream_pair();
        configure_stream(&local).unwrap();
        let mut buffer = [0u8; 4];
        let idle = read_timeout(&mut local, &mut buffer, Duration::from_millis(20)).unwrap_err();
        assert!(matches!(idle.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock));
        assert_eq!(write_timeout(&mut local, b"ping", Duration::from_secs(1)).unwrap(), 4);
        // Drain the request first: closing with unread data resets the connection
        // instead of delivering the queued reply followed by EOF.
        let mut echoed = [0u8; 4];
        peer.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        peer.write_all(b"done").unwrap();
        drop(peer);
        assert_eq!(read_timeout(&mut local, &mut buffer, Duration::from_secs(1)).unwrap(), 4);
        assert_eq!(&buffer, b"done");
        assert_eq!(read_timeout(&mut local, &mut buffer, Duration::from_secs(1)).unwrap(), 0);
    }

    #[test]
    fn plain_input_descriptors_reject_sockets_and_hardlink_aliases() {
        let (socket, _peer) = stream_pair();
        assert!(reject_socket_alias(socket.as_raw_fd(), &[]).is_err());
        let duplicate = socket.try_clone().unwrap();
        assert!(reject_socket_alias(duplicate.as_raw_fd(), &[socket.as_raw_fd()]).is_err());

        let (reader, _writer) = pipe();
        assert!(reject_socket_alias(reader.as_raw_fd(), &[]).is_ok());

        let temp = private_directory();
        let one = temp.path().join("one");
        let two = temp.path().join("two");
        std::fs::write(&one, b"x").unwrap();
        std::fs::hard_link(&one, &two).unwrap();
        let first = File::open(&one).unwrap();
        let alias = File::open(&two).unwrap();
        assert!(reject_socket_alias(first.as_raw_fd(), &[]).is_ok());
        assert!(reject_socket_alias(first.as_raw_fd(), &[alias.as_raw_fd()]).is_err());
        assert!(reject_socket_alias(first.as_raw_fd(), &[reader.as_raw_fd()]).is_ok());
    }

    #[test]
    fn backup_output_must_be_new_private_and_separate_from_inputs() {
        let temp = private_directory();
        let dir = Dir::open_private(temp.path()).unwrap();
        let adopt = |file: File, inputs: &[Descriptor]| {
            // output_file takes ownership of the number, so hand it a duplicate it may close.
            let duplicate = file.try_clone().unwrap();
            let fd = duplicate.as_raw_fd();
            std::mem::forget(duplicate);
            output_file(fd, inputs)
        };
        let fresh = dir.open_file("fresh", Open::CreateNew).unwrap();
        let input = dir.open_file("input", Open::CreateNew).unwrap();
        assert!(adopt(fresh.try_clone().unwrap(), &[input.as_raw_fd()]).is_ok());
        assert!(adopt(fresh.try_clone().unwrap(), &[fresh.as_raw_fd()]).is_err());
        let mut used = dir.open_file("used", Open::CreateNew).unwrap();
        used.write_all(b"existing").unwrap();
        assert!(adopt(used, &[]).is_err());
        assert!(adopt(dir.open_file("fresh", Open::Read).unwrap(), &[]).is_err());
        let (reader, writer) = pipe();
        assert!(adopt(writer, &[input.as_raw_fd()]).is_ok());
        assert!(adopt(reader, &[]).is_err());
    }
}
