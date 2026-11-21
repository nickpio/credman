//! Operating-system boundary. Every descriptor, socket, permission and process call lives here.
//! The rest of the crate names no OS type, so a new backend only has to provide this surface.
//!
//! `unix` serves Linux, Android, macOS, the BSDs and illumos/Solaris. Linux keeps its original
//! system calls; other systems use the closest equivalent and fail closed where none exists.
//! `unsupported` compiles everywhere else and refuses to start a vault command.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(not(unix))]
mod unsupported;
#[cfg(not(unix))]
pub(crate) use unsupported::*;

/// How a file inside a private directory is opened. Symlinks are never followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Open {
    /// Existing file, read only.
    Read,
    /// New file, write only. Fails if the name exists.
    CreateNew,
    /// New file opened without write access. Fault injection uses it to force a real write error.
    CreateNewReadOnly,
    /// Read-write, created if missing. Used for the owner lock.
    Lock,
}
