//! Ties a child process to a pseudo-terminal the server holds.
//!
//! A scanner must stop when the call that started it is cancelled, when the
//! client disconnects and when the server itself dies. Signalling the child
//! does not cover that. A tool started through `sudo` runs as root, so the
//! server has no permission to signal it, a wrapper script leaves
//! grandchildren behind, and a server killed with SIGKILL runs no cleanup
//! at all.
//!
//! The kernel does cover it. The child becomes the leader of a new session
//! whose controlling terminal is a pty, and the server keeps the only handle
//! to the master side. When that handle closes, on drop or because the server
//! process ended, the kernel hangs the terminal up and sends SIGHUP to the
//! session. That delivery needs no permission, and `sudo` passes it on to the
//! command it runs.

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use tokio::process::Command;

/// The master side of a child's controlling terminal. Dropping it hangs up
/// the child's session.
pub(crate) struct Leash {
    _master: OwnedFd,
}

impl Leash {
    /// Make the process `cmd` spawns a session leader on a new pty.
    ///
    /// The child's stdin, stdout and stderr are left alone, only its
    /// controlling terminal changes. Both descriptors are close-on-exec, so
    /// no other child inherits the master and keeps the terminal open.
    pub(crate) fn attach(cmd: &mut Command) -> io::Result<Self> {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
        grantpt(&master)?;
        unlockpt(&master)?;
        let name = ptsname(&master, Vec::new())?;
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
            .open(OsStr::from_bytes(name.as_bytes()))?;
        // SAFETY: the closure runs between fork and exec, where only
        // async-signal-safe calls are allowed. It makes three system calls
        // and allocates nothing.
        unsafe {
            cmd.pre_exec(move || {
                // An ignored signal stays ignored across exec. A server
                // started under `nohup` ignores SIGHUP, and its tools would
                // inherit that and outlive the hangup.
                if libc::signal(libc::SIGHUP, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(io::Error::last_os_error());
                }
                rustix::process::setsid()?;
                rustix::process::ioctl_tiocsctty(&slave)?;
                Ok(())
            });
        }
        Ok(Self { _master: master })
    }
}
