//! Thin portability layer for the few operating-system facilities the kernel uses: an exclusive advisory file
//! lock, process groups for probes, and the current user id. On Unix they are the real facilities; on other
//! platforms the lock is the standard library's own (`File::lock`), process groups degrade to killing the child,
//! and the uid is 0 (the peer-credential subsystem of `identity` is Unix-only).

use std::fs::File;

/// Take an exclusive advisory lock, waiting for it.
pub fn lock_exclusive(f: &File) -> std::io::Result<()> {
    f.lock()
}

/// Take an exclusive advisory lock without waiting; `false` when another holder has it.
pub fn try_lock_exclusive(f: &File) -> bool {
    f.try_lock().is_ok()
}

/// Release a lock taken with `lock_exclusive` / `try_lock_exclusive` (closing the file releases it as well).
pub fn unlock(f: &File) {
    let _ = f.unlock();
}

/// Put the child in its own process group so a timeout can end everything it started.
#[cfg(unix)]
pub fn own_process_group(cmd: &mut std::process::Command) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0)
}

#[cfg(not(unix))]
pub fn own_process_group(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd
}

/// End the whole process group of `pid` (the child's own group).
#[cfg(unix)]
pub fn kill_process_group(pid: u32) {
    unsafe {
        libc::killpg(pid as libc::pid_t, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
pub fn kill_process_group(_pid: u32) {}

/// The effective numeric user id (0 where the platform has none).
#[cfg(unix)]
pub fn getuid() -> u32 {
    unsafe { libc::getuid() }
}

#[cfg(not(unix))]
pub fn getuid() -> u32 {
    0
}
