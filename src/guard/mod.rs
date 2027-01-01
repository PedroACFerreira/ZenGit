//! Headless process-group supervisor, TTY/signal handoff, patient stdio writers,
//! parent-death orphan reaper (`orphan`), and linearizable singleflight coalescer (`singleflight`).

mod orphan;
mod singleflight;

pub use orphan::{arm_process_orphan_guard, is_already_orphaned};
pub use singleflight::run_empty_tree_diff_singleflight;

use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::{Command, ExitStatus, Stdio},
    sync::{Mutex, OnceLock, atomic::Ordering as AtomicOrdering},
    time::{Duration, Instant},
};

#[cfg(target_has_atomic = "64")]
type RawCounter = std::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
type RawCounter = std::sync::atomic::AtomicUsize;

pub(super) struct AtomicCounter(RawCounter);

impl AtomicCounter {
    pub(super) const fn new(v: usize) -> Self {
        #[cfg(target_has_atomic = "64")]
        {
            Self(RawCounter::new(v as u64))
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            Self(RawCounter::new(v))
        }
    }

    #[inline]
    #[allow(clippy::unnecessary_cast)]
    pub(super) fn load(&self, ord: AtomicOrdering) -> u64 {
        self.0.load(ord) as u64
    }

    #[inline]
    pub(super) fn fetch_add(&self, n: usize, ord: AtomicOrdering) {
        #[cfg(target_has_atomic = "64")]
        self.0.fetch_add(n as u64, ord);
        #[cfg(not(target_has_atomic = "64"))]
        self.0.fetch_add(n, ord);
    }
}

#[cfg(unix)]
use std::{
    process::Child,
    sync::{
        Once,
        atomic::{AtomicBool, AtomicI32, AtomicU8},
    },
};

#[cfg(unix)]
use orphan::{
    OrphanOutput, ParentWatch, has_running_helper, parent_watch, proc_cpu_and_io,
    proc_in_disk_sleep,
};

/// Supervision stage: `0` = unarmed, `1` = `supervise_child_loop` owns reaping, `2` = `zgit-ppid` reaping.
#[cfg(unix)]
pub(super) static ORPHAN_STAGE: AtomicU8 = AtomicU8::new(0);
#[cfg(unix)]
pub(super) const ORPHAN_TICK: Duration = Duration::from_millis(250);
#[cfg(unix)]
pub(super) static FORWARDED_SIGNAL: AtomicI32 = AtomicI32::new(0);
#[cfg(unix)]
pub(super) static ACTIVE_LEADER_PGID: AtomicI32 = AtomicI32::new(0);
#[cfg(unix)]
pub(super) static STDOUT_BYTES_WRITTEN: AtomicCounter = AtomicCounter::new(0);

static UNCONFIRMED_LAUNCHER_SEEN: OnceLock<Option<OsString>> = OnceLock::new();

pub fn set_unconfirmed_launcher_seen(tagged: Option<OsString>) {
    let _ = UNCONFIRMED_LAUNCHER_SEEN.set(tagged);
}

#[cfg(unix)]
extern "C" fn record_signal(sig: libc::c_int) {
    FORWARDED_SIGNAL.store(sig, AtomicOrdering::Release);
}

static CHILD_SPAWN_COUNT: AtomicCounter = AtomicCounter::new(0);

/// Children this process has started. Unchanged across a call means the call ran no `git`.
pub fn child_spawn_count() -> u64 {
    CHILD_SPAWN_COUNT.load(AtomicOrdering::Relaxed)
}

/// Every `git` child, here and in other modules, is prepared by this just before it spawns, so this is
/// also where it is counted.
pub fn scrub_internal_zgit_env(cmd: &mut Command) {
    CHILD_SPAWN_COUNT.fetch_add(1, AtomicOrdering::Relaxed);
    const KEYS: &str = "ZGIT_SEEN_BINS ZGIT_BYPASS ZGIT_REPORT_ROUTE_FILE ZGIT_AUTOWARM_CHILD ZGIT_AUTOUPDATE_CHILD ZGIT_FORCE_AUTOWARM";
    for k in KEYS.split_ascii_whitespace() {
        cmd.env_remove(k);
    }
    if let Some(Some(tagged)) = UNCONFIRMED_LAUNCHER_SEEN.get() {
        cmd.env("ZGIT_SEEN_BINS", tagged);
    }
}

/// `restore_tty_sigs` resets `SIGINT`/`SIGQUIT` in the child unless `zgit` itself was started ignoring them.
pub(crate) fn configure_child_pre_exec(cmd: &mut Command, own_pgrp: bool, restore_tty_sigs: bool) {
    #[cfg(unix)]
    let (ign_int, ign_quit) = orig_tty_sigs_ignored();
    #[cfg(not(unix))]
    let (ign_int, ign_quit) = (false, false);
    cfg_pre_exec_tty(cmd, own_pgrp, restore_tty_sigs && !ign_int, restore_tty_sigs && !ign_quit);
}

fn cfg_pre_exec_tty(cmd: &mut Command, own_pgrp: bool, r_int: bool, r_quit: bool) {
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        #[cfg(target_os = "linux")]
        let expected_ppid = libc::getpid();
        cmd.pre_exec(move || {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            restore_file_size_signal();
            if r_int {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
            }
            if r_quit {
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            }
            if own_pgrp {
                let _ = libc::setpgid(0, 0);
            }
            #[cfg(target_os = "linux")]
            {
                let _ = libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGTERM as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if libc::getppid() != expected_ppid {
                    libc::_exit(143);
                }
            }
            Ok(())
        });
    }
    #[cfg(not(unix))]
    let _ = (cmd, own_pgrp, r_int, r_quit);
}

/// Restores `SIGCHLD` to `SIG_DFL` (clearing `SA_NOCLDWAIT`) if a parent launcher ignored it.
pub fn normalize_sigchld() {
    #[cfg(unix)]
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut old) == 0
            && (old.sa_sigaction == libc::SIG_IGN || (old.sa_flags & libc::SA_NOCLDWAIT) != 0)
        {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut sa.sa_mask);
            let _ = libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
        }
    }
}

#[cfg(unix)]
static SIGCHLD_PIPE_W: AtomicI32 = AtomicI32::new(-1);

#[cfg(unix)]
#[inline]
unsafe fn raw_errno_ptr() -> *mut libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
    return unsafe { libc::__errno_location() };
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    return unsafe { libc::__error() };
    #[cfg(any(target_os = "openbsd", target_os = "netbsd", target_os = "android"))]
    return unsafe { libc::__errno() };
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    return unsafe { libc::___errno() };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "dragonfly",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    return std::ptr::null_mut();
}

#[cfg(unix)]
extern "C" fn on_sigchld_wake(_sig: libc::c_int) {
    let w = SIGCHLD_PIPE_W.load(AtomicOrdering::Relaxed);
    if w >= 0 {
        unsafe {
            let ep = raw_errno_ptr();
            let saved = if ep.is_null() { 0 } else { *ep };
            let _ = libc::write(w, (&1u8 as *const u8).cast(), 1);
            if !ep.is_null() {
                *ep = saved;
            }
        }
    }
}

/// Lazily initializes a `CLOEXEC` non-blocking `SIGCHLD` self-pipe for kernels without `pidfd_open`.
#[cfg(unix)]
fn sigchld_self_pipe_read_fd() -> Option<libc::c_int> {
    static PIPE_R: OnceLock<Option<libc::c_int>> = OnceLock::new();
    *PIPE_R.get_or_init(|| unsafe {
        let mut fds: [libc::c_int; 2] = [-1; 2];
        #[cfg(target_os = "linux")]
        let ok = libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) == 0;
        #[cfg(not(target_os = "linux"))]
        let ok = libc::pipe(fds.as_mut_ptr()) == 0 && {
            let good = fds.iter().all(|&fd| {
                let (df, sf) = (libc::fcntl(fd, libc::F_GETFD), libc::fcntl(fd, libc::F_GETFL));
                df >= 0
                    && sf >= 0
                    && libc::fcntl(fd, libc::F_SETFD, df | libc::FD_CLOEXEC) >= 0
                    && libc::fcntl(fd, libc::F_SETFL, sf | libc::O_NONBLOCK) >= 0
            });
            if !good {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            good
        };
        if !ok {
            return None;
        }
        SIGCHLD_PIPE_W.store(fds[1], AtomicOrdering::Release);
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigchld_wake as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART | libc::SA_NOCLDSTOP;
        if libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut()) != 0 {
            SIGCHLD_PIPE_W.store(-1, AtomicOrdering::Release);
            libc::close(fds[0]);
            libc::close(fds[1]);
            return None;
        }
        Some(fds[0])
    })
}

#[cfg(unix)]
#[inline]
pub(crate) fn set_raw_fd_nonblock(fd: libc::c_int, on: bool) {
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let nf = if on { fl | libc::O_NONBLOCK } else { fl & !libc::O_NONBLOCK };
            let _ = libc::fcntl(fd, libc::F_SETFL, nf);
        }
    }
}

#[inline]
pub(crate) fn note_stdout_bytes_written(n: usize) {
    #[cfg(unix)]
    if n > 0 {
        STDOUT_BYTES_WRITTEN.fetch_add(n, AtomicOrdering::Relaxed);
    }
    #[cfg(not(unix))]
    let _ = n;
}

#[cfg(unix)]
static FILE_SIZE_SIGNAL_ONCE: Once = Once::new();
#[cfg(unix)]
static FILE_SIZE_SIGNAL_OURS: AtomicBool = AtomicBool::new(false);

/// Ignore `SIGXFSZ` so small `ulimit -f` yields `EFBIG` on cache writes instead of killing `zgit`.
pub fn ignore_file_size_signal() {
    #[cfg(unix)]
    FILE_SIZE_SIGNAL_ONCE.call_once(|| {
        if !signal_is_ignored(libc::SIGXFSZ) {
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
            FILE_SIZE_SIGNAL_OURS.store(true, AtomicOrdering::Relaxed);
        }
    });
}

/// Async-signal-safe, so it can run between `fork` and `exec`.
pub fn restore_file_size_signal() {
    #[cfg(unix)]
    if FILE_SIZE_SIGNAL_OURS.load(AtomicOrdering::Relaxed) {
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_DFL) };
    }
}

#[inline]
pub fn reset_sigpipe_default() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(unix)]
pub(super) fn signal_is_ignored(sig: libc::c_int) -> bool {
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN
    }
}

#[cfg(unix)]
static ORIG_TTY_SIGS_IGNORED: OnceLock<(bool, bool)> = OnceLock::new();

/// Whether `(SIGINT, SIGQUIT)` were ignored at startup, captured before `zgit` ignores them itself.
#[cfg(unix)]
pub(super) fn orig_tty_sigs_ignored() -> (bool, bool) {
    *ORIG_TTY_SIGS_IGNORED
        .get_or_init(|| (signal_is_ignored(libc::SIGINT), signal_is_ignored(libc::SIGQUIT)))
}

/// Children sharing the terminal's foreground group must receive `Ctrl-C` / `Ctrl-\` themselves.
#[cfg(unix)]
pub(super) fn should_restore_tty_sigs() -> bool {
    has_any_tty()
}

#[cfg(unix)]
unsafe fn set_sigaction(
    sig: libc::c_int,
    handler: libc::sighandler_t,
    old: Option<&mut libc::sigaction>,
) -> bool {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        let old_ptr = old.map_or(std::ptr::null_mut(), |o| o as *mut libc::sigaction);
        libc::sigaction(sig, &sa, old_ptr) == 0
    }
}

#[cfg(unix)]
pub(super) fn install_supervisor_signal_handlers(own_pgrp: bool) -> (bool, bool) {
    let (parent_ignored_int, parent_ignored_quit) = orig_tty_sigs_ignored();
    FORWARDED_SIGNAL.store(0, AtomicOrdering::Release);
    let h = record_signal as *const () as libc::sighandler_t;
    for sig in [libc::SIGTERM, libc::SIGHUP] {
        if !signal_is_ignored(sig) {
            unsafe { set_sigaction(sig, h, None) };
        }
    }
    if !parent_ignored_int {
        // Ignore `SIGINT`/`SIGQUIT` in `zgit` when sharing a controlling TTY foreground group (`!own_pgrp`).
        unsafe { set_sigaction(libc::SIGINT, if own_pgrp { h } else { libc::SIG_IGN }, None) };
    }
    if !own_pgrp && !parent_ignored_quit {
        unsafe { set_sigaction(libc::SIGQUIT, libc::SIG_IGN, None) };
    }
    (parent_ignored_int, parent_ignored_quit)
}

#[cfg(unix)]
pub(super) fn restore_supervisor_signal_handlers() {
    let (parent_ignored_int, parent_ignored_quit) = orig_tty_sigs_ignored();
    for sig in [libc::SIGTERM, libc::SIGHUP] {
        if !signal_is_ignored(sig) {
            unsafe { set_sigaction(sig, libc::SIG_DFL, None) };
        }
    }
    if !parent_ignored_int {
        unsafe { set_sigaction(libc::SIGINT, libc::SIG_DFL, None) };
    }
    if !parent_ignored_quit {
        unsafe { set_sigaction(libc::SIGQUIT, libc::SIG_DFL, None) };
    }
    let pending = take_forwarded_signal();
    if pending != 0 {
        reraise_fatal_signal(pending);
    }
}

#[cfg(unix)]
pub(crate) struct CompanionSignalGuard {
    prev: [(libc::c_int, Option<libc::sigaction>); 4],
}

#[cfg(unix)]
impl CompanionSignalGuard {
    pub(crate) fn arm() -> Self {
        FORWARDED_SIGNAL.store(0, AtomicOrdering::Release);
        let h = record_signal as *const () as libc::sighandler_t;
        let prev = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT].map(|sig| {
            if signal_is_ignored(sig) {
                (sig, None)
            } else {
                let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
                if unsafe { set_sigaction(sig, h, Some(&mut old)) } {
                    (sig, Some(old))
                } else {
                    (sig, None)
                }
            }
        });
        Self { prev }
    }
}

#[cfg(unix)]
impl Drop for CompanionSignalGuard {
    fn drop(&mut self) {
        for &(sig, ref old_opt) in &self.prev {
            if let Some(old) = old_opt {
                unsafe { libc::sigaction(sig, old, std::ptr::null_mut()) };
            }
        }
        let pending = take_forwarded_signal();
        if pending != 0 {
            reraise_fatal_signal(pending);
        }
    }
}

#[cfg(unix)]
#[inline]
pub(crate) fn take_forwarded_signal() -> libc::c_int {
    FORWARDED_SIGNAL.swap(0, AtomicOrdering::Relaxed)
}

#[cfg(unix)]
pub(crate) fn reraise_forwarded_signal(sig: libc::c_int) -> ! {
    reraise_fatal_signal(sig)
}

#[cfg(unix)]
#[inline]
fn has_controlling_tty() -> bool {
    unsafe {
        let fd =
            libc::open(c"/dev/tty".as_ptr(), libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC);
        if fd >= 0 {
            libc::close(fd);
        }
        fd >= 0
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn has_stdio_tty() -> bool {
    static STDIO_TTY: OnceLock<bool> = OnceLock::new();
    *STDIO_TTY.get_or_init(|| unsafe {
        [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
            .into_iter()
            .any(|fd| libc::isatty(fd) == 1)
    })
}

#[cfg(unix)]
#[inline]
pub(super) fn has_any_tty() -> bool {
    static ANY_TTY: OnceLock<bool> = OnceLock::new();
    *ANY_TTY.get_or_init(|| has_stdio_tty() || has_controlling_tty())
}

#[cfg(unix)]
#[inline]
pub(super) fn stdout_is_pipe_or_socket() -> bool {
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(libc::STDOUT_FILENO, &mut st) == 0
            && matches!((st.st_mode as libc::mode_t) & libc::S_IFMT, libc::S_IFIFO | libc::S_IFSOCK)
    }
}

#[inline]
pub(super) fn is_synchronous_headless_stream() -> bool {
    static SYNC_HEADLESS: OnceLock<bool> = OnceLock::new();
    *SYNC_HEADLESS.get_or_init(|| {
        #[cfg(unix)]
        {
            env::var_os("ZGIT_NO_GUARD").is_none()
                && !has_any_tty()
                && stdout_is_pipe_or_socket()
                && !signal_is_ignored(libc::SIGINT)
                && !signal_is_ignored(libc::SIGHUP)
        }
        #[cfg(not(unix))]
        false
    })
}

pub fn direct_exec_git(git_bin: &Path, args: &[OsString], wrapper_seen: Option<OsString>) -> ! {
    if wrapper_seen.is_none() {
        crate::stats::ensure_recorded_before_exec(args);
    }
    reset_sigpipe_default();
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        // `SIG_IGN` survives `exec`, so undo any left by `install_supervisor_signal_handlers`.
        if let Some(&(ign_int, ign_quit)) = ORIG_TTY_SIGS_IGNORED.get() {
            if !ign_int {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
            }
            if !ign_quit {
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            }
        }
    }
    restore_file_size_signal();
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    if let Some(seen) = wrapper_seen {
        cmd.env("ZGIT_SEEN_BINS", seen);
    }
    cmd.args(args);
    let fail_exec = |err: io::Error| -> ! {
        let _ = writeln!(io::stderr(), "zgit: failed to exec {}: {err}", git_bin.display());
        std::process::exit(127);
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut err = cmd.exec();
        for attempt in 0..8u32 {
            if err.raw_os_error() != Some(libc::ETXTBSY) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2u64 << attempt.min(4)));
            err = cmd.exec();
        }
        fail_exec(err)
    }
    #[cfg(not(unix))]
    match cmd.status() {
        Ok(st) => std::process::exit(propagate_exit_status(st)),
        Err(err) => fail_exec(err),
    }
}

pub(super) fn configured_timeout() -> Option<Duration> {
    #[cfg(unix)]
    if has_any_tty() {
        return None;
    }
    let secs: u64 = env::var_os("ZGIT_PIPE_STALL_SECS")?.to_string_lossy().trim().parse().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs.min(315_360_000)))
}

pub fn run_git_supervised(git_bin: &Path, args: &[OsString], sin: Option<&[u8]>) -> i32 {
    run_git_supervised_with_fallback(git_bin, args, sin, sin.is_none().then_some(args))
}

pub fn run_git_supervised_with_fallback(
    bin: &Path,
    a: &[OsString],
    s: Option<&[u8]>,
    fb: Option<&[OsString]>,
) -> i32 {
    let (headless_sync, timeout) = (is_synchronous_headless_stream(), configured_timeout());
    if s.is_none() && !headless_sync && timeout.is_none() {
        direct_exec_git(bin, a, None);
    }
    run_watched(bin, a, s, fb)
}

#[cfg(unix)]
pub(super) fn run_watched(
    bin: &Path,
    args: &[OsString],
    sin: Option<&[u8]>,
    fb: Option<&[OsString]>,
) -> i32 {
    let (watch_p, timeout, own_pgrp) =
        (is_synchronous_headless_stream(), configured_timeout(), !has_any_tty());
    let parent = if watch_p && own_pgrp { parent_watch() } else { ParentWatch::Unsupported };
    if ORPHAN_STAGE.compare_exchange(0, 1, AtomicOrdering::AcqRel, AtomicOrdering::Acquire).is_err()
        && ORPHAN_STAGE.load(AtomicOrdering::Acquire) == 2
    {
        loop {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = install_supervisor_signal_handlers(own_pgrp);

    let mut cmd = Command::new(bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(args);
    if watch_p && own_pgrp && env::var_os("GIT_TERMINAL_PROMPT").is_none() {
        cmd.env("GIT_TERMINAL_PROMPT", "0");
    }
    cmd.stdin(if sin.is_some() { Stdio::piped() } else { Stdio::inherit() });
    cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    configure_child_pre_exec(&mut cmd, own_pgrp, should_restore_tty_sigs());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let em = matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM));
            if (e.kind() == io::ErrorKind::WouldBlock || em)
                && let Some(fb_args) = fb
            {
                direct_exec_git(bin, fb_args, None);
            }
            let _ = writeln!(io::stderr(), "zgit: failed to spawn {}: {e}", bin.display());
            return 127;
        }
    };
    let scfg: SupCfg = (child.id() as libc::pid_t, own_pgrp, parent, timeout);
    let Some(payload) = sin else {
        return supervise(&mut child, scfg, None);
    };
    if payload.is_empty() {
        drop(child.stdin.take());
        return supervise(&mut child, scfg, None);
    }

    let inline_holder = Mutex::new(child.stdin.take());
    std::thread::scope(|s| {
        let mut inline_stdin: InlineStdin<'_> = None;
        let feed = || {
            if let Ok(mut g) = inline_holder.lock()
                && let Some(mut w) = g.take()
            {
                let _ = w.write_all(payload);
            }
        };
        if std::thread::Builder::new().spawn_scoped(s, feed).is_err()
            && let Ok(mut g) = inline_holder.lock()
            && let Some(w) = g.take()
        {
            use std::os::fd::AsRawFd;
            set_raw_fd_nonblock(w.as_raw_fd(), true);
            inline_stdin = Some((w, payload));
        }
        supervise(&mut child, scfg, inline_stdin)
    })
}

#[cfg(unix)]
type InlineStdin<'a> = Option<(std::process::ChildStdin, &'a [u8])>;
#[cfg(unix)]
type SupCfg = (libc::pid_t, bool, ParentWatch, Option<Duration>);

#[cfg(unix)]
pub(super) struct ChildExitWait {
    owned_fd: Option<libc::c_int>,
    sigchld_rfd: Option<libc::c_int>,
}

#[cfg(unix)]
impl ChildExitWait {
    pub(super) fn new(pid: libc::pid_t) -> Self {
        #[cfg(target_os = "linux")]
        let owned_fd = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint);
            (fd >= 0).then_some(fd as libc::c_int)
        };
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        let owned_fd = orphan::open_kqueue_proc_exit(pid).ok();
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        let owned_fd: Option<libc::c_int> = None;
        let _ = pid;
        let sigchld_rfd = owned_fd.is_none().then(sigchld_self_pipe_read_fd).flatten();
        Self { owned_fd, sigchld_rfd }
    }

    pub(super) fn wait_ms(&self, max_ms: libc::c_int) {
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            return;
        }
        if let Some(fd) = self.owned_fd.or(self.sigchld_rfd) {
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let _ = unsafe { libc::poll(&mut pfd, 1, max_ms) };
            if let Some(rfd) = self.sigchld_rfd {
                let mut drain = [0u8; 64];
                while unsafe { libc::read(rfd, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            }
        } else {
            std::thread::sleep(Duration::from_millis(max_ms.clamp(1, 5) as u64));
        }
    }
}

#[cfg(unix)]
impl Drop for ChildExitWait {
    fn drop(&mut self) {
        if let Some(fd) = self.owned_fd.take() {
            unsafe { libc::close(fd) };
        }
    }
}

#[cfg(unix)]
fn supervise(
    child: &mut Child,
    (pid, own_pgrp, parent, stall): SupCfg,
    mut in_sin: InlineStdin<'_>,
) -> i32 {
    let (mut deadline, mut moved) = (stall.and_then(|d| Instant::now().checked_add(d)), (0, 0));
    let mut orphan = (parent == ParentWatch::AlreadyDead).then(|| OrphanOutput::new(pid as u32));
    #[cfg(target_os = "linux")]
    let child_pidfd = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint);
        (fd >= 0).then_some(fd as libc::c_int)
    };
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let child_pidfd = orphan::open_kqueue_proc_exit(pid).ok();
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let child_pidfd: Option<libc::c_int> = None;
    let sigchld_rfd = child_pidfd.is_none().then(sigchld_self_pipe_read_fd).flatten();
    let child_wait_fd = child_pidfd.or(sigchld_rfd);

    let (mut idle_poll_ms, mut killed_by_sig) = (1 as libc::c_int, None);
    let code = loop {
        if let Some((mut sin, rem)) = in_sin.take() {
            match sin.write(rem) {
                Ok(n) if n < rem.len() => in_sin = Some((sin, &rem[n..])),
                Err(e) => {
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                        in_sin = Some((sin, rem));
                    }
                }
                _ => drop(sin),
            }
        }
        if let Some(rfd) = sigchld_rfd {
            let mut drain = [0u8; 64];
            while unsafe { libc::read(rfd, drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
        }
        match child.try_wait() {
            Ok(Some(st)) => break propagate_exit_status(st),
            Ok(None) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
            Err(_) => break 1,
        }
        let sig = take_forwarded_signal();
        if sig != 0 {
            let _ = term_grace(child, (pid, own_pgrp), sig, 128 + sig);
            killed_by_sig = Some(sig);
            break 128 + sig;
        }
        if let Some(limit) = stall {
            let mut queued: libc::c_int = 0;
            unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::FIONREAD, &mut queued) };
            let now = (queued, proc_cpu_and_io(pid as u32));
            if now != moved || has_running_helper(pid as u32) || proc_in_disk_sleep(pid as u32) {
                moved = now;
                deadline = Instant::now().checked_add(limit);
            }
        }
        if orphan.is_none()
            && let ParentWatch::PollPpid(orig_ppid) = parent
            && unsafe { libc::getppid() } != orig_ppid
        {
            orphan = Some(OrphanOutput::new(pid as u32));
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl)
            || orphan.as_mut().is_some_and(OrphanOutput::is_abandoned)
        {
            crate::stats::record_orphan_reap();
            break term_grace(child, (pid, own_pgrp), libc::SIGTERM, 143);
        }

        let wait_ms: libc::c_int = match (child_wait_fd, deadline) {
            (Some(_), Some(dl)) => {
                dl.saturating_duration_since(Instant::now()).as_millis().clamp(1, 250) as i32
            }
            (Some(_), None) if orphan.is_some() => ORPHAN_TICK.as_millis() as libc::c_int,
            (Some(_), None) if matches!(parent, ParentWatch::PollPpid(_)) => 50,
            (Some(_), None) => 250,
            (None, _) => {
                let cur = idle_poll_ms;
                idle_poll_ms = (idle_poll_ms * 2).min(15);
                cur
            }
        };

        let (mut pfds, mut nfds, mut watch_pfd) =
            ([libc::pollfd { fd: -1, events: libc::POLLIN, revents: 0 }; 3], 0usize, false);
        if let ParentWatch::Watched(pfd) = parent
            && orphan.is_none()
        {
            pfds[nfds].fd = pfd;
            nfds += 1;
            watch_pfd = true;
        }
        if let Some(cfd) = child_wait_fd {
            pfds[nfds].fd = cfd;
            nfds += 1;
        }
        if let Some((ref sin, _)) = in_sin {
            use std::os::fd::AsRawFd;
            pfds[nfds] = libc::pollfd { fd: sin.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            nfds += 1;
        }
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            continue;
        }
        if nfds > 0 {
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, wait_ms) };
            if rc > 0 && watch_pfd && (pfds[0].revents & libc::POLLIN) != 0 {
                orphan = Some(OrphanOutput::new(pid as u32));
            }
        } else {
            std::thread::sleep(Duration::from_millis(wait_ms as u64));
        }
    };
    drop(in_sin);
    if let Some(cfd) = child_pidfd {
        unsafe { libc::close(cfd) };
    }
    if let Some(sig) = killed_by_sig {
        reraise_fatal_signal(sig);
    }
    code
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn attach_child_to_kill_on_close_job(child: &std::process::Child) {
    use std::os::windows::io::AsRawHandle;
    type VoidP = *mut std::ffi::c_void;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct JobBasic {
        times: [i64; 2],
        limit_flags: u32,
        ws: [usize; 2],
        active_lim: u32,
        affinity: usize,
        prio_sched: [u32; 2],
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct JobExt {
        basic: JobBasic,
        io: [u64; 6],
        limits: [usize; 4],
    }

    unsafe extern "system" {
        fn CreateJobObjectW(attrs: VoidP, name: *const u16) -> VoidP;
        fn SetInformationJobObject(h: VoidP, cls: i32, info: *const u8, len: u32) -> i32;
        fn AssignProcessToJobObject(h: VoidP, proc_h: VoidP) -> i32;
        fn CloseHandle(h: VoidP) -> i32;
    }

    const EXT_INFO: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    static WIN_JOB: OnceLock<usize> = OnceLock::new();
    let job_addr = *WIN_JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if h.is_null() {
            return 0;
        }
        let mut info = JobExt::default();
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let len = u32::try_from(std::mem::size_of::<JobExt>()).unwrap_or(0);
        if SetInformationJobObject(h, EXT_INFO, (&info as *const JobExt).cast(), len) == 0 {
            let _ = CloseHandle(h);
            0
        } else {
            h as usize
        }
    });
    if job_addr != 0 {
        unsafe {
            let _ = AssignProcessToJobObject(job_addr as VoidP, child.as_raw_handle());
        }
    }
}

#[cfg(all(windows, not(target_pointer_width = "64")))]
fn attach_child_to_kill_on_close_job(_child: &std::process::Child) {}

#[cfg(not(unix))]
pub(super) fn run_watched(
    bin: &Path,
    args: &[OsString],
    sin: Option<&[u8]>,
    fb: Option<&[OsString]>,
) -> i32 {
    let mut cmd = Command::new(bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(args).stdin(if sin.is_some() { Stdio::piped() } else { Stdio::inherit() });
    cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(fb_args) = fb {
                direct_exec_git(bin, fb_args, None);
            }
            let _ = writeln!(io::stderr(), "zgit: failed to spawn {}: {e}", bin.display());
            return 127;
        }
    };
    #[cfg(windows)]
    attach_child_to_kill_on_close_job(&child);
    let (timeout, h) = (configured_timeout(), Mutex::new(child.stdin.take()));
    std::thread::scope(|s| {
        if let Some(payload) = sin {
            let feed = || {
                if let Ok(mut g) = h.lock()
                    && let Some(mut w) = g.take()
                {
                    let _ = w.write_all(payload);
                }
            };
            if let Err(e) = std::thread::Builder::new().spawn_scoped(s, feed) {
                // Feeding inline could block forever, and closing stdin early would truncate the
                // query, so stop this child and rerun the caller's stdin-free command if it has one.
                let _ = child.kill();
                let _ = child.wait();
                if let Some(fb_args) = fb {
                    direct_exec_git(bin, fb_args, None);
                }
                let _ = writeln!(io::stderr(), "zgit: failed to feed {}: {e}", bin.display());
                return 127;
            }
        }
        let Some(deadline) = timeout.and_then(|limit| Instant::now().checked_add(limit)) else {
            return child.wait().map_or(1, propagate_exit_status);
        };
        let mut backoff_ms = 1u64;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return propagate_exit_status(st),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(10);
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return 124;
                }
                Err(_) => return 1,
            }
        }
    })
}

#[cfg(unix)]
fn terminate_target(pid: libc::pid_t, sig: libc::c_int, own_pgrp: bool) {
    if pid > 1 {
        unsafe {
            if !own_pgrp || libc::kill(-pid, sig) != 0 {
                let _ = libc::kill(pid, sig);
            }
        }
    }
}

#[cfg(unix)]
pub(super) fn kill_pgrp_with_grace(pgid: libc::pid_t) {
    if pgid > 1 {
        unsafe { libc::kill(-pgid, libc::SIGTERM) };
        for _ in 0..150 {
            if unsafe { libc::kill(-pgid, 0) } != 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }
}

#[cfg(unix)]
pub(super) fn term_grace(ch: &mut Child, (pid, pg): (libc::pid_t, bool), sig: i32, rc: i32) -> i32 {
    terminate_target(pid, sig, pg);
    // Allow 1.5s for `git` lockfile cleanup (`unlink(.git/index.lock)`) before escalating to `SIGKILL`.
    for _ in 0..150 {
        if let Ok(Some(_)) = ch.try_wait() {
            return rc;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    terminate_target(pid, libc::SIGKILL, pg);
    let _ = ch.wait();
    rc
}

#[cfg(unix)]
pub(super) fn reraise_fatal_signal(sig: libc::c_int) -> ! {
    unsafe {
        set_sigaction(sig, libc::SIG_DFL, None);
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, sig);
        let _ = libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
        libc::raise(sig);
    }
    std::process::exit(128 + sig)
}

pub(super) fn propagate_exit_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            #[cfg(target_os = "linux")]
            unsafe {
                libc::prctl(
                    libc::PR_SET_DUMPABLE,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
            }
            #[cfg(all(unix, not(target_os = "linux")))]
            unsafe {
                let _ =
                    libc::setrlimit(libc::RLIMIT_CORE, &libc::rlimit { rlim_cur: 0, rlim_max: 0 });
            }
            reraise_fatal_signal(sig);
        }
    }
    1
}

#[cfg(unix)]
pub(crate) fn wait_fd_writable(fd: i32) -> bool {
    loop {
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            return false;
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if rc > 0 {
            return true;
        }
        if rc == 0 {
            continue;
        }
        if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            return FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) == 0;
        }
        return false;
    }
}

#[cfg(unix)]
pub fn write_all_patient<W: Write>(w: &mut W, mut buf: &[u8], fd: i32) -> io::Result<()> {
    while !buf.is_empty() {
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        match w.write(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(n) => {
                if fd == libc::STDOUT_FILENO {
                    note_stdout_bytes_written(n);
                }
                buf = &buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
                    return Err(e);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !wait_fd_writable(fd) {
                    if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
                        return Err(io::Error::from(io::ErrorKind::Interrupted));
                    }
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn flush_patient<W: Write>(w: &mut W, fd: i32) -> io::Result<()> {
    loop {
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        match w.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
                    return Err(e);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !wait_fd_writable(fd) {
                    if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
                        return Err(io::Error::from(io::ErrorKind::Interrupted));
                    }
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Writes `bytes` directly to `STDOUT_FILENO`; returns `None` if a non-`EPIPE` error occurs before byte 1.
pub fn try_write_stdout_raw_or_fallback(bytes: &[u8]) -> Option<i32> {
    #[cfg(unix)]
    {
        let mut written = 0usize;
        while written < bytes.len() {
            let rem = &bytes[written..];
            let cap = rem.len().min(64 * 1024);
            let n = unsafe { libc::write(libc::STDOUT_FILENO, rem.as_ptr().cast(), cap) };
            if n > 0 {
                note_stdout_bytes_written(n as usize);
                written += n as usize;
                continue;
            }
            if n == 0 {
                return (written > 0).then_some(128);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EAGAIN) if wait_fd_writable(libc::STDOUT_FILENO) => {}
                Some(libc::EAGAIN) => return (written > 0).then_some(128),
                Some(libc::EPIPE) => return Some(141),
                _ if written == 0 => return None,
                Some(libc::EFBIG) => {
                    restore_file_size_signal();
                    unsafe {
                        libc::raise(libc::SIGXFSZ);
                    }
                    let _ = writeln!(io::stderr(), "fatal: write error: File too large");
                    return Some(128);
                }
                _ => {
                    let full = err.to_string();
                    let msg = full.split(" (os error ").next().unwrap_or(&full);
                    let _ = writeln!(io::stderr(), "fatal: write error: {msg}");
                    return Some(128);
                }
            }
        }
        Some(0)
    }
    #[cfg(not(unix))]
    {
        let (mut out, mut written) = (io::stdout().lock(), 0usize);
        let fail = |w: usize, e: io::Error| -> Option<i32> {
            if e.kind() == io::ErrorKind::BrokenPipe {
                Some(141)
            } else if w == 0 {
                None
            } else {
                let _ = writeln!(io::stderr(), "fatal: write error: {e}");
                Some(128)
            }
        };
        while written < bytes.len() {
            match out.write(&bytes[written..]) {
                Ok(0) => return (written > 0).then_some(128),
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return fail(written, e),
            }
        }
        out.flush().map_or_else(|e| fail(written, e), |()| Some(0))
    }
}

pub(crate) fn stdout_and_stderr_share_target() -> bool {
    #[cfg(unix)]
    unsafe {
        let (mut s1, mut s2): (libc::stat, libc::stat) = (std::mem::zeroed(), std::mem::zeroed());
        let ok = libc::fstat(libc::STDOUT_FILENO, &mut s1) == 0
            && libc::fstat(libc::STDERR_FILENO, &mut s2) == 0;
        ok && s1.st_dev == s2.st_dev
            && s1.st_ino == s2.st_ino
            && ((s1.st_mode as libc::mode_t) & libc::S_IFMT) != libc::S_IFCHR
    }
    #[cfg(not(unix))]
    false
}
