//! Systems without a backend. The crate compiles, and every vault command stops at `harden`
//! with an unsupported-system error before it reads a seed or touches storage.
//!
//! The handle types have no values, so code that holds one is unreachable. Each function that
//! would create a handle fails instead. A real backend replaces this file; nothing else changes.
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::ops::RangeInclusive;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use zeroize::Zeroizing;

use super::Open;

pub(crate) type Descriptor = i32;
pub(crate) const CURL: &str = "curl";
pub(crate) const NULL_DEVICE: &str = "";

fn unsupported<T>() -> io::Result<T> { Err(io::Error::from(io::ErrorKind::Unsupported)) }

pub(crate) struct Stream(Infallible);

impl Stream {
    pub(crate) fn shutdown(&self, _how: Shutdown) -> io::Result<()> { match self.0 {} }
}
impl Read for Stream {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> { match self.0 {} }
}
impl Write for Stream {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> { match self.0 {} }
    fn flush(&mut self) -> io::Result<()> { match self.0 {} }
}

pub(crate) struct Dir(Infallible);

impl Dir {
    pub(crate) fn open_private(_path: &Path) -> io::Result<Self> { unsupported() }
    pub(crate) fn open_parent(_path: &Path) -> io::Result<(Self, String)> { unsupported() }
    pub(crate) fn open_file(&self, _name: &str, _open: Open) -> io::Result<File> { match self.0 {} }
    pub(crate) fn exists(&self, _name: &str) -> io::Result<bool> { match self.0 {} }
    pub(crate) fn unlink(&self, _name: &str) -> io::Result<()> { match self.0 {} }
    pub(crate) fn rename(&self, _from: &str, _to: &str, _create_only: bool) -> io::Result<()> { match self.0 {} }
    pub(crate) fn sync(&self) -> io::Result<()> { match self.0 {} }
    pub(crate) fn lock_exclusive(&self, _file: &File) -> io::Result<()> { match self.0 {} }
    pub(crate) fn private_socket(&self, _name: &str) -> io::Result<bool> { match self.0 {} }
    pub(crate) fn connect(&self, _path: &Path, _name: &str, _timeout: Duration) -> io::Result<Stream> { match self.0 {} }
}

pub(crate) struct Listener(Infallible);

impl Listener {
    pub(crate) fn bind(_path: &Path, _backlog: usize) -> io::Result<Self> { unsupported() }
    pub(crate) fn accept(&self) -> io::Result<Stream> { match self.0 {} }
}

pub(crate) fn peer_is_owner(stream: &Stream) -> bool { match stream.0 {} }
pub(crate) fn receive_nonblocking(stream: &Stream, _buffer: &mut [u8]) -> io::Result<usize> { match stream.0 {} }
pub(crate) fn read_timeout(stream: &mut Stream, _buffer: &mut [u8], _timeout: Duration) -> io::Result<usize> { match stream.0 {} }
pub(crate) fn write_timeout(stream: &mut Stream, _bytes: &[u8], _timeout: Duration) -> io::Result<usize> { match stream.0 {} }
pub(crate) fn configure_stream(stream: &Stream) -> io::Result<()> { match stream.0 {} }
pub(crate) fn claim_stream(stream: &Stream) -> io::Result<()> { match stream.0 {} }

pub(crate) fn claim(_fd: Descriptor) -> io::Result<()> { unsupported() }
pub(crate) fn read_descriptor(_fd: Descriptor, _limit: usize) -> io::Result<Zeroizing<Vec<u8>>> { unsupported() }
pub(crate) fn close_unlisted(_keep: &BTreeSet<Descriptor>) -> io::Result<()> { unsupported() }
pub(crate) fn stream_from_descriptor(_fd: Descriptor) -> io::Result<Stream> { unsupported() }
pub(crate) fn distinct_sockets(_descriptors: impl Iterator<Item = Descriptor>) -> io::Result<()> { unsupported() }
pub(crate) fn reject_socket_alias(_fd: Descriptor, _others: &[Descriptor]) -> io::Result<()> { unsupported() }
pub(crate) fn output_file(_fd: Descriptor, _inputs: &[Descriptor]) -> io::Result<File> { unsupported() }

/// Every command calls this first, so nothing else in this file is reached in practice.
pub(crate) fn harden() -> io::Result<()> { unsupported() }
pub(crate) fn harden_child(_command: &mut Command) -> io::Result<()> { unsupported() }
pub(crate) fn nonblocking_cloexec<T>(_target: &T) -> io::Result<()> { unsupported() }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pollable(Infallible);

impl Pollable {
    pub(crate) fn of<T>(_target: &T) -> Self { unreachable!("no pollable object exists on an unsupported system") }
    pub(crate) fn listener(listener: &Listener) -> Self { match listener.0 {} }
    pub(crate) fn stdout() -> Self { unreachable!("no pollable object exists on an unsupported system") }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Interest { target: Option<Pollable> }

impl Interest {
    pub(crate) fn read(target: Option<Pollable>) -> Self { Self { target } }
    pub(crate) fn write(target: Option<Pollable>) -> Self { Self { target } }
    pub(crate) fn signaled(&self) -> bool { self.target.is_some() }
    pub(crate) fn readable(&self) -> bool { self.target.is_some() }
}

pub(crate) fn wait(_interests: &mut [Interest], _timeout_ms: i32) -> io::Result<usize> { unsupported() }

pub(crate) fn stdin_file() -> File { unreachable!("standard input is not adopted on an unsupported system") }
pub(crate) fn stdout_nonblocking() -> io::Result<()> { unsupported() }
pub(crate) fn write_stdout(_bytes: &[u8]) -> io::Result<usize> { unsupported() }

pub(crate) fn trusted_file(_path: &Path, _sizes: RangeInclusive<u64>) -> io::Result<()> { unsupported() }
