//! Headless process-group supervisor, parent-death orphan reaper (`pidfd` on Linux, `kqueue` on macOS),
//! and linearizable start-after-arrival empty-tree diff storm singleflight coalescer.

use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::{
    process::Child,
    sync::{
        Once,
        atomic::{AtomicI32, AtomicU8},
    },
};

use crate::{
    auth::{cache_secret_for_file, fnv1a_128, keyed_fast_hash64, mix64, siphash24_keyed},
    sys::{
        atomic_write_private, cache_root_dir, contains_subslice, create_private_dir_all, le_i32,
        le_u32, le_u64, open_private_ro, open_private_rw,
    },
};

const MAX_FLIGHT_BYTES: usize = 8 * 1024 * 1024;
const MAX_FLIGHT_STDERR: usize = 256 * 1024;
#[cfg(unix)]
static ORPHAN_GUARD_ONCE: Once = Once::new();

/// Coordinates handoff between the in-process `zgit-ppid` watcher and `supervise_child_loop`:
/// `0` = unarmed / in-process work, `1` = `supervise_child_loop` owns child reaping, `2` = `zgit-ppid` actively reaping.
#[cfg(unix)]
static ORPHAN_STAGE: AtomicU8 = AtomicU8::new(0);
#[cfg(unix)]
const ORPHAN_TICK: Duration = Duration::from_millis(250);
#[cfg(unix)]
const DEFAULT_ORPHAN_STALL_SECS: u64 = 30;

#[cfg(unix)]
static FORWARDED_SIGNAL: AtomicI32 = AtomicI32::new(0);
#[cfg(unix)]
static ACTIVE_LEADER_PGID: AtomicI32 = AtomicI32::new(0);
static UNCONFIRMED_LAUNCHER_SEEN: OnceLock<Option<OsString>> = OnceLock::new();

pub fn set_unconfirmed_launcher_seen(tagged: Option<OsString>) {
    let _ = UNCONFIRMED_LAUNCHER_SEEN.set(tagged);
}

#[cfg(unix)]
extern "C" fn record_signal(sig: libc::c_int) {
    FORWARDED_SIGNAL.store(sig, AtomicOrdering::Relaxed);
}

pub fn scrub_internal_zgit_env(cmd: &mut Command) {
    cmd.env_remove("ZGIT_SEEN_BINS")
        .env_remove("ZGIT_BYPASS")
        .env_remove("ZGIT_REPORT_ROUTE_FILE")
        .env_remove("ZGIT_AUTOWARM_CHILD")
        .env_remove("ZGIT_FORCE_AUTOWARM")
        .env_remove("ZGIT_NO_STATS");
    if let Some(Some(tagged)) = UNCONFIRMED_LAUNCHER_SEEN.get() {
        cmd.env("ZGIT_SEEN_BINS", tagged);
    }
}

pub(crate) fn configure_child_pre_exec(cmd: &mut Command, own_pgrp: bool, restore_tty_sigs: bool) {
    configure_child_pre_exec_tty(cmd, own_pgrp, restore_tty_sigs, restore_tty_sigs);
}

fn configure_child_pre_exec_tty(
    cmd: &mut Command,
    own_pgrp: bool,
    restore_int: bool,
    restore_quit: bool,
) {
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            restore_file_size_signal();
            if restore_int {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
            }
            if restore_quit {
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            }
            if own_pgrp {
                let _ = libc::setpgid(0, 0);
            }
            #[cfg(target_os = "linux")]
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    #[cfg(not(unix))]
    let _ = (cmd, own_pgrp, restore_int, restore_quit);
}

/// Restores sane `SIGCHLD` (`SIG_DFL`, clearing `SA_NOCLDWAIT`) if a parent launcher (e.g. Perl
/// `$SIG{CHLD}='IGNORE'`, Python `SIG_IGN`, or legacy daemon) left `SIGCHLD` ignored, which would
/// otherwise cause `waitpid` to fail with `ECHILD` instead of returning child exit statuses.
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
            sa.sa_flags = 0;
            let _ = libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
        }
    }
}

#[cfg(unix)]
static SIGCHLD_PIPE_W: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

#[cfg(unix)]
#[inline]
unsafe fn raw_errno_ptr() -> *mut libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
    unsafe {
        libc::__errno_location()
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    unsafe {
        libc::__error()
    }
    #[cfg(any(target_os = "openbsd", target_os = "netbsd", target_os = "android"))]
    unsafe {
        libc::__errno()
    }
}

#[cfg(unix)]
extern "C" fn on_sigchld_wake(_sig: libc::c_int) {
    let w = SIGCHLD_PIPE_W.load(AtomicOrdering::Relaxed);
    if w >= 0 {
        unsafe {
            let ep = raw_errno_ptr();
            let saved = *ep;
            let b: u8 = 1;
            let _ = libc::write(w, (&b as *const u8).cast(), 1);
            *ep = saved;
        }
    }
}

/// Lazily initializes a `CLOEXEC` non-blocking `SIGCHLD` self-pipe for kernels without `pidfd_open`
/// (Linux `< 5.3`, BSDs), giving sub-millisecond child-exit wakeups with zero polling CPU.
#[cfg(unix)]
fn sigchld_self_pipe_read_fd() -> Option<libc::c_int> {
    static PIPE_R: OnceLock<Option<libc::c_int>> = OnceLock::new();
    *PIPE_R.get_or_init(|| unsafe {
        let mut fds: [libc::c_int; 2] = [-1; 2];
        #[cfg(target_os = "linux")]
        let ok = libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) == 0;
        #[cfg(not(target_os = "linux"))]
        let ok = if libc::pipe(fds.as_mut_ptr()) == 0 {
            let mut good = true;
            for &fd in &fds {
                let df = libc::fcntl(fd, libc::F_GETFD);
                let sf = libc::fcntl(fd, libc::F_GETFL);
                if df < 0
                    || sf < 0
                    || libc::fcntl(fd, libc::F_SETFD, df | libc::FD_CLOEXEC) < 0
                    || libc::fcntl(fd, libc::F_SETFL, sf | libc::O_NONBLOCK) < 0
                {
                    good = false;
                }
            }
            if !good {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            good
        } else {
            false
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
static STDOUT_BYTES_WRITTEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[inline]
pub(crate) fn note_stdout_bytes_written(n: usize) {
    #[cfg(unix)]
    if n > 0 {
        STDOUT_BYTES_WRITTEN.fetch_add(n as u64, AtomicOrdering::Relaxed);
    }
    #[cfg(not(unix))]
    let _ = n;
}

#[cfg(unix)]
static FILE_SIZE_SIGNAL_ONCE: std::sync::Once = std::sync::Once::new();
#[cfg(unix)]
static FILE_SIZE_SIGNAL_OURS: AtomicBool = AtomicBool::new(false);

/// A small `ulimit -f` must cost us the cache, not the command: writes then fail with `EFBIG` instead of killing `zgit`.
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
fn signal_is_ignored(sig: libc::c_int) -> bool {
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN
    }
}

#[cfg(unix)]
fn install_supervisor_signal_handlers(own_pgrp: bool) -> (bool, bool) {
    FORWARDED_SIGNAL.store(0, AtomicOrdering::Relaxed);
    let h = record_signal as *const () as libc::sighandler_t;
    for sig in [libc::SIGTERM, libc::SIGHUP] {
        if !signal_is_ignored(sig) {
            unsafe {
                libc::signal(sig, h);
            }
        }
    }
    let parent_ignored_int = signal_is_ignored(libc::SIGINT);
    if !parent_ignored_int {
        unsafe {
            // When sharing a controlling TTY foreground group (`!own_pgrp`), ignore `SIGINT`/`SIGQUIT` in `zgit`
            // (POSIX `system()` semantics) so `Ctrl-C` / `Ctrl-\` inside `less` never kills `zgit` prematurely.
            libc::signal(libc::SIGINT, if own_pgrp { h } else { libc::SIG_IGN });
        }
    }
    let parent_ignored_quit = signal_is_ignored(libc::SIGQUIT);
    if !own_pgrp && !parent_ignored_quit {
        unsafe {
            libc::signal(libc::SIGQUIT, libc::SIG_IGN);
        }
    }
    (parent_ignored_int, parent_ignored_quit)
}

#[cfg(unix)]
pub(crate) struct CompanionSignalGuard {
    prev: [(libc::c_int, libc::sighandler_t); 4],
}

#[cfg(unix)]
impl CompanionSignalGuard {
    pub(crate) fn arm() -> Self {
        FORWARDED_SIGNAL.store(0, AtomicOrdering::Relaxed);
        let h = record_signal as *const () as libc::sighandler_t;
        let mut prev = [
            (libc::SIGINT, libc::SIG_DFL),
            (libc::SIGTERM, libc::SIG_DFL),
            (libc::SIGHUP, libc::SIG_DFL),
            (libc::SIGQUIT, libc::SIG_DFL),
        ];
        for slot in &mut prev {
            let sig = slot.0;
            if signal_is_ignored(sig) {
                slot.1 = libc::SIG_IGN;
            } else {
                let old = unsafe { libc::signal(sig, h) };
                if old != libc::SIG_ERR {
                    slot.1 = old;
                }
            }
        }
        Self { prev }
    }
}

#[cfg(unix)]
impl Drop for CompanionSignalGuard {
    fn drop(&mut self) {
        for &(sig, old) in &self.prev {
            if old != libc::SIG_IGN {
                unsafe {
                    libc::signal(sig, old);
                }
            }
        }
        let pending = FORWARDED_SIGNAL.swap(0, AtomicOrdering::Relaxed);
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
        let fd = libc::open(
            c"/dev/tty".as_ptr(),
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if fd >= 0 {
            libc::close(fd);
            true
        } else {
            false
        }
    }
}

#[cfg(unix)]
#[inline]
fn has_stdio_tty() -> bool {
    static STDIO_TTY: OnceLock<bool> = OnceLock::new();
    *STDIO_TTY.get_or_init(|| unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1
            || libc::isatty(libc::STDOUT_FILENO) == 1
            || libc::isatty(libc::STDERR_FILENO) == 1
    })
}

#[cfg(unix)]
#[inline]
fn has_any_tty() -> bool {
    static ANY_TTY: OnceLock<bool> = OnceLock::new();
    *ANY_TTY.get_or_init(|| has_stdio_tty() || has_controlling_tty())
}

#[cfg(unix)]
#[inline]
fn stdout_is_pipe_or_socket() -> bool {
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(libc::STDOUT_FILENO, &mut st) == 0
            && matches!(st.st_mode & libc::S_IFMT, libc::S_IFIFO | libc::S_IFSOCK)
    }
}

#[inline]
fn is_synchronous_headless_stream() -> bool {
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
        {
            false
        }
    })
}

/// Arms a zero-CPU kernel wait on the launching parent (`pidfd_open` / `kqueue`) so accelerated walks,
/// multi-core verifies, and singleflight leaders stop once the parent is gone AND the output is abandoned.
pub fn arm_process_orphan_guard() {
    #[cfg(unix)]
    if is_synchronous_headless_stream() {
        ORPHAN_GUARD_ONCE.call_once(|| {
            let parent = parent_watch();
            if parent == ParentWatch::Unsupported {
                return;
            }
            let _ = std::thread::Builder::new()
                .name("zgit-ppid".into())
                .spawn(move || {
                    match parent {
                        ParentWatch::Watched(fd) => {
                            let mut pfd = libc::pollfd {
                                fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            while unsafe { libc::poll(&mut pfd, 1, -1) } <= 0 {
                                if std::io::Error::last_os_error().raw_os_error()
                                    != Some(libc::EINTR)
                                {
                                    return;
                                }
                            }
                        }
                        ParentWatch::PollPpid(orig_ppid) => {
                            while ORPHAN_STAGE.load(AtomicOrdering::Acquire) == 0
                                && unsafe { libc::getppid() } == orig_ppid
                            {
                                std::thread::sleep(ORPHAN_TICK);
                            }
                            if ORPHAN_STAGE.load(AtomicOrdering::Acquire) != 0 {
                                return;
                            }
                        }
                        ParentWatch::AlreadyDead => {}
                        ParentWatch::Unsupported => return,
                    }
                    let mut output = OrphanOutput::new(std::process::id());
                    while ORPHAN_STAGE.load(AtomicOrdering::Acquire) == 0 {
                        if output.is_abandoned() {
                            if ORPHAN_STAGE
                                .compare_exchange(
                                    0,
                                    2,
                                    AtomicOrdering::AcqRel,
                                    AtomicOrdering::Acquire,
                                )
                                .is_err()
                            {
                                return;
                            }
                            let pgid = ACTIVE_LEADER_PGID.load(AtomicOrdering::Acquire);
                            if pgid > 1 {
                                unsafe {
                                    let _ = libc::kill(-pgid, libc::SIGTERM);
                                }
                                for _ in 0..150 {
                                    if unsafe { libc::kill(-pgid, 0) } != 0 {
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(10));
                                }
                                unsafe {
                                    let _ = libc::kill(-pgid, libc::SIGKILL);
                                }
                            }
                            crate::stats::record_orphan_reap();
                            std::process::exit(143);
                        }
                        std::thread::sleep(ORPHAN_TICK);
                    }
                });
        });
    }
}

pub fn direct_exec_git(git_bin: &Path, args: &[OsString], wrapper_seen: Option<OsString>) -> ! {
    if wrapper_seen.is_none() {
        crate::stats::ensure_recorded_before_exec(args);
    }
    reset_sigpipe_default();
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
    restore_file_size_signal();
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    if let Some(seen) = wrapper_seen {
        cmd.env("ZGIT_SEEN_BINS", seen);
    }
    cmd.args(args);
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
        let _ = writeln!(
            std::io::stderr(),
            "zgit: failed to exec {}: {err}",
            git_bin.display()
        );
        std::process::exit(127);
    }
    #[cfg(not(unix))]
    {
        match cmd.status() {
            Ok(st) => std::process::exit(propagate_exit_status(st)),
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "zgit: failed to exec {}: {err}",
                    git_bin.display()
                );
                std::process::exit(127);
            }
        }
    }
}

fn configured_timeout() -> Option<Duration> {
    #[cfg(unix)]
    if has_any_tty() {
        return None;
    }
    let secs: u64 = env::var_os("ZGIT_PIPE_STALL_SECS")?
        .to_string_lossy()
        .trim()
        .parse()
        .ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

pub fn run_git_supervised(git_bin: &Path, args: &[OsString], stdin_payload: Option<&[u8]>) -> i32 {
    let fallback = stdin_payload.is_none().then_some(args);
    run_git_supervised_with_fallback(git_bin, args, stdin_payload, fallback)
}

pub fn run_git_supervised_with_fallback(
    git_bin: &Path,
    args: &[OsString],
    stdin_payload: Option<&[u8]>,
    exec_fallback_args: Option<&[OsString]>,
) -> i32 {
    let headless_sync = is_synchronous_headless_stream();
    let timeout = configured_timeout();
    if stdin_payload.is_none() && !headless_sync && timeout.is_none() {
        direct_exec_git(git_bin, args, None);
    }
    run_git_watched_group(
        git_bin,
        args,
        stdin_payload,
        headless_sync,
        timeout,
        exec_fallback_args,
    )
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ParentWatch {
    Watched(libc::c_int),
    PollPpid(libc::pid_t),
    AlreadyDead,
    Unsupported,
}

/// One watch on the original parent for the whole process. Re-opening later would watch whichever process
/// adopted us if the parent had died in between.
#[cfg(unix)]
fn parent_watch() -> ParentWatch {
    static WATCH: OnceLock<ParentWatch> = OnceLock::new();
    *WATCH.get_or_init(open_parent_watch)
}

#[inline]
pub fn is_already_orphaned() -> bool {
    #[cfg(unix)]
    {
        parent_watch() == ParentWatch::AlreadyDead
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Decides whether an orphan's stdout is still wanted. A dead parent alone proves nothing (another process
/// may be reading the pipe); a closed read end, or no output movement for the stall limit, does.
#[cfg(unix)]
struct OrphanOutput {
    writer_pid: u32,
    stall_limit: Duration,
    closed_only: bool,
    last: Option<(bool, libc::c_int, u64, u64)>,
    moved_at: Instant,
}

#[cfg(unix)]
impl OrphanOutput {
    fn new(writer_pid: u32) -> Self {
        let secs = env::var("ZGIT_ORPHAN_STALL_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|&s| s > 0);
        Self {
            writer_pid,
            stall_limit: Duration::from_secs(secs.unwrap_or(DEFAULT_ORPHAN_STALL_SECS)),
            closed_only: parent_watch() == ParentWatch::AlreadyDead,
            last: None,
            moved_at: Instant::now(),
        }
    }

    fn is_abandoned(&mut self) -> bool {
        let mut pfd = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: libc::POLLOUT,
            revents: 0,
        };
        let mut queued: libc::c_int = 0;
        unsafe {
            libc::poll(&mut pfd, 1, 0);
            libc::ioctl(libc::STDOUT_FILENO, libc::FIONREAD, &mut queued);
        }
        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return true;
        }
        let writable = pfd.revents & libc::POLLOUT != 0;
        let effective_pid = if self.writer_pid == std::process::id() {
            let pgid = ACTIVE_LEADER_PGID.load(AtomicOrdering::Acquire);
            if pgid > 1 {
                pgid as u32
            } else {
                self.writer_pid
            }
        } else {
            self.writer_pid
        };
        if self.closed_only {
            // Already reparented to PID 1 / `systemd --user`: keep quiet readers (`writable`) alive
            // indefinitely, while reaping if stdout's pipe buffer stays completely full (`!writable`)
            // without any queued-byte or writer wakeup/write progress for `stall_limit`.
            if writable {
                self.moved_at = Instant::now();
                return false;
            }
            let (a, w) = proc_pipe_full_progress(effective_pid);
            let now = Some((false, queued, a, w));
            if self.last != now {
                self.last = now;
                self.moved_at = Instant::now();
            }
            return self.moved_at.elapsed() >= self.stall_limit;
        }
        if writable
            && (has_running_helper(effective_pid)
                || !proc_activity_observable(effective_pid)
                || proc_in_disk_sleep(effective_pid))
        {
            self.moved_at = Instant::now();
            return false;
        }
        // When stdout is writable (empty pipe, live reader waiting), count CPU ticks + write I/O so a
        // quiet CPU-bound `log -S` over mmap'd packs is never killed, while a truly idle orphaned `cat-file` is.
        let (activity, wakeups) = if writable {
            (proc_cpu_and_io(effective_pid), 0)
        } else {
            proc_pipe_full_progress(effective_pid)
        };
        let now = Some((writable, queued, activity, wakeups));
        if self.last != now {
            self.last = now;
            self.moved_at = Instant::now();
        }
        self.moved_at.elapsed() >= self.stall_limit
    }
}

/// Lists direct child PIDs across all threads of `pid` on Linux (`/proc/<pid>/task/*/children`).
#[cfg(target_os = "linux")]
fn linux_child_pids(pid: u32) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        if let Ok(txt) = fs::read_to_string(ent.path().join("children")) {
            for tok in txt.split_whitespace() {
                if let Ok(cpid) = tok.parse::<u32>()
                    && cpid > 0
                    && !out.contains(&cpid)
                {
                    out.push(cpid);
                }
            }
        }
    }
    out
}

/// True while the supervised git (or `zgit` itself during `stream_render`) has live helper/worker children.
#[cfg(target_os = "linux")]
fn has_running_helper(pid: u32) -> bool {
    !linux_child_pids(pid).is_empty()
}

#[cfg(target_os = "macos")]
fn macos_child_pids(pid: u32) -> Vec<u32> {
    unsafe extern "C" {
        fn proc_listchildpids(
            ppid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }
    let mut pids: [libc::pid_t; 64] = [0; 64];
    let byte_len = std::mem::size_of_val(&pids) as libc::c_int;
    let n = unsafe { proc_listchildpids(pid as libc::c_int, pids.as_mut_ptr().cast(), byte_len) };
    if n <= 0 {
        return Vec::new();
    }
    pids.into_iter()
        .filter(|&p| p > 0)
        .map(|p| p as u32)
        .collect()
}

#[cfg(target_os = "macos")]
fn has_running_helper(pid: u32) -> bool {
    !macos_child_pids(pid).is_empty()
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn has_running_helper(_pid: u32) -> bool {
    false
}

/// Reads one counter from `/proc/<pid>/<file>` on Linux.
#[cfg(target_os = "linux")]
fn proc_counter(pid: u32, file: &str, key: &str) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/{file}"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix(key)?.trim().parse().ok())
        })
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn proc_activity_observable(pid: u32) -> bool {
    fs::metadata(format!("/proc/{pid}/stat")).is_ok()
}

#[cfg(target_os = "macos")]
fn proc_activity_observable(pid: u32) -> bool {
    macos_task_info(pid).is_some()
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn proc_activity_observable(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn proc_in_disk_sleep(pid: u32) -> bool {
    let check_one = |p: u32| -> bool {
        fs::read_to_string(format!("/proc/{p}/stat"))
            .ok()
            .and_then(|s| s.get(s.rfind(')')? + 2..)?.chars().next())
            .is_some_and(|st| st == 'D')
    };
    if check_one(pid) {
        return true;
    }
    if pid == std::process::id() {
        return linux_child_pids(pid).into_iter().any(check_one);
    }
    false
}

#[cfg(all(unix, not(target_os = "linux")))]
fn proc_in_disk_sleep(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn proc_single_cpu_ticks(pid: u32) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            let after = s.get(s.rfind(')')? + 2..)?;
            let mut it = after.split_whitespace();
            let u: u64 = it.nth(11)?.parse().ok()?;
            let k: u64 = it.next()?.parse().ok()?;
            Some(u.wrapping_add(k))
        })
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn proc_cpu_and_io(pid: u32) -> u64 {
    let cpu = proc_single_cpu_ticks(pid);
    let rch = if pid == std::process::id() {
        0
    } else {
        proc_counter(pid, "io", "rchar:")
    };
    let mut total = cpu
        .wrapping_add(rch)
        .wrapping_add(proc_counter(pid, "io", "wchar:"));
    if pid == std::process::id() {
        for cpid in linux_child_pids(pid) {
            total = total
                .wrapping_add(proc_single_cpu_ticks(cpid))
                .wrapping_add(proc_counter(cpid, "io", "wchar:"));
        }
    }
    total
}

#[cfg(target_os = "linux")]
fn proc_pipe_full_progress(pid: u32) -> (u64, u64) {
    let written = if pid == std::process::id() {
        STDOUT_BYTES_WRITTEN.load(AtomicOrdering::Relaxed)
    } else {
        proc_counter(pid, "io", "wchar:")
    };
    (
        written,
        proc_counter(pid, "status", "voluntary_ctxt_switches:"),
    )
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Default)]
struct MacProcTaskInfo {
    pti_virtual_size: u64,
    pti_resident_size: u64,
    pti_total_user: u64,
    pti_total_system: u64,
    pti_threads_user: u64,
    pti_threads_system: u64,
    pti_policy: i32,
    pti_faults: i32,
    pti_pageins: i32,
    pti_cow_faults: i32,
    pti_messages_sent: i32,
    pti_messages_received: i32,
    pti_syscalls_mach: i32,
    pti_syscalls_unix: i32,
    pti_csw: i32,
    pti_threadnum: i32,
    pti_numrunning: i32,
    pti_priority: i32,
}

#[cfg(target_os = "macos")]
fn macos_task_info(pid: u32) -> Option<MacProcTaskInfo> {
    unsafe extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }
    const PROC_PIDTASKINFO: libc::c_int = 4;
    let mut ti = MacProcTaskInfo::default();
    let need = std::mem::size_of::<MacProcTaskInfo>() as libc::c_int;
    let got = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDTASKINFO,
            0,
            (&mut ti as *mut MacProcTaskInfo).cast(),
            need,
        )
    };
    (got >= need).then_some(ti)
}

#[cfg(target_os = "macos")]
fn macos_mach_ticks_to_nanos(ticks: u64) -> u64 {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }
    static TB: OnceLock<(u64, u64)> = OnceLock::new();
    let &(num, den) = TB.get_or_init(|| {
        let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
        if unsafe { mach_timebase_info(&mut info) } == 0 && info.denom > 0 {
            (info.numer as u64, info.denom as u64)
        } else {
            (1, 1)
        }
    });
    ((ticks as u128 * num as u128) / den as u128) as u64
}

#[cfg(target_os = "macos")]
fn proc_cpu_and_io(pid: u32) -> u64 {
    let Some(ti) = macos_task_info(pid) else {
        return 0;
    };
    if pid == std::process::id() {
        // Quantize self CPU into 25 ms buckets so `zgit-ppid`'s ~15 us/tick polling never moves
        // the activity counter while genuine in-process work advances it 40x/second.
        let cpu_ns = macos_mach_ticks_to_nanos(ti.pti_total_user.wrapping_add(ti.pti_total_system));
        let mut total = (cpu_ns / 25_000_000)
            .wrapping_add(STDOUT_BYTES_WRITTEN.load(AtomicOrdering::Relaxed))
            .wrapping_add(ti.pti_pageins as u32 as u64);
        for cpid in macos_child_pids(pid) {
            if let Some(cti) = macos_task_info(cpid) {
                total = total
                    .wrapping_add(cti.pti_total_user)
                    .wrapping_add(cti.pti_total_system)
                    .wrapping_add(cti.pti_syscalls_unix as u32 as u64);
            }
        }
        return total;
    }
    ti.pti_total_user
        .wrapping_add(ti.pti_total_system)
        .wrapping_add(ti.pti_syscalls_unix as u32 as u64)
        .wrapping_add(ti.pti_pageins as u32 as u64)
}

#[cfg(target_os = "macos")]
fn proc_pipe_full_progress(pid: u32) -> (u64, u64) {
    if pid == std::process::id() {
        return (STDOUT_BYTES_WRITTEN.load(AtomicOrdering::Relaxed), 0);
    }
    let Some(ti) = macos_task_info(pid) else {
        return (0, 0);
    };
    (ti.pti_syscalls_unix as u32 as u64, ti.pti_csw as u32 as u64)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn proc_cpu_and_io(_pid: u32) -> u64 {
    0
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn proc_pipe_full_progress(_pid: u32) -> (u64, u64) {
    (0, 0)
}

#[cfg(target_os = "linux")]
fn proc_matches_our_pidns() -> bool {
    let me = std::process::id().to_string();
    fs::read_link("/proc/self").is_ok_and(|p| p.to_str() == Some(me.as_str()))
}

#[cfg(target_os = "linux")]
fn is_adopted_by_reaper(ppid: libc::pid_t) -> bool {
    if ppid <= 0 || !proc_matches_our_pidns() {
        // `ppid == 0` or an unmounted outer `/proc` (`unshare --pid` without `--mount-proc`)
        // means our live parent is in an ancestor or custom PID namespace.
        return false;
    }
    if ppid == 1 {
        // Distinguish a real init reaper (`systemd`, `init`, `tini`, `dumb-init`) from an app
        // running directly as container PID 1 (`python`, `node`, `sh`, `bash`).
        return fs::read_to_string("/proc/1/comm").is_ok_and(|c| {
            matches!(
                c.trim(),
                "systemd"
                    | "init"
                    | "tini"
                    | "dumb-init"
                    | "docker-init"
                    | "catatonit"
                    | "s6-svscan"
                    | "runit"
            )
        });
    }
    // Check world-readable `/proc/<ppid>/cmdline` (`/proc/<ppid>/exe` returns EACCES on non-dumpable
    // `systemd --user` under Fedora SELinux): require `argv[0]` to be `systemd` (`.../systemd`) AND
    // an exact `--user` argument so neither `prctl("systemd")` nor `python --user systemd-foo` matches.
    let Ok(cmd) = fs::read(format!("/proc/{ppid}/cmdline")) else {
        return false;
    };
    let mut args = cmd.split(|&b| b == 0);
    let Some(argv0) = args.next() else {
        return false;
    };
    let is_systemd_bin = argv0 == b"systemd" || argv0.ends_with(b"/systemd");
    is_systemd_bin && args.any(|a| a == b"--user")
}

#[cfg(target_os = "linux")]
fn open_parent_watch() -> ParentWatch {
    unsafe {
        let ppid = libc::getppid();
        if ppid <= 0 {
            return ParentWatch::Unsupported;
        }
        if is_adopted_by_reaper(ppid) {
            return ParentWatch::AlreadyDead;
        }
        if ppid == 1 {
            return ParentWatch::Unsupported;
        }
        let fd = libc::syscall(libc::SYS_pidfd_open, ppid, 0 as libc::c_uint);
        if fd < 0 {
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                || libc::getppid() != ppid
            {
                ParentWatch::AlreadyDead
            } else {
                // Linux kernels `< 5.3` (e.g. Debian 9/10, Ubuntu 16.04/18.04, RHEL 7) lack `pidfd_open`:
                // poll `getppid() != ppid` directly inside the supervisor tick loop!
                ParentWatch::PollPpid(ppid)
            };
        }
        let rfd = fd as libc::c_int;
        if libc::getppid() != ppid {
            libc::close(rfd);
            return ParentWatch::AlreadyDead;
        }
        ParentWatch::Watched(rfd)
    }
}

#[cfg(target_os = "macos")]
fn open_parent_watch() -> ParentWatch {
    unsafe {
        let ppid = libc::getppid();
        if ppid <= 1 {
            return ParentWatch::AlreadyDead;
        }
        let kq = libc::kqueue();
        if kq < 0 {
            return ParentWatch::PollPpid(ppid);
        }
        let fl = libc::fcntl(kq, libc::F_GETFD);
        if fl >= 0 {
            let _ = libc::fcntl(kq, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
        let kev = libc::kevent {
            ident: ppid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        if libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) < 0 {
            let dead = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                || libc::getppid() != ppid;
            libc::close(kq);
            return if dead {
                ParentWatch::AlreadyDead
            } else {
                ParentWatch::PollPpid(ppid)
            };
        }
        if libc::getppid() != ppid {
            libc::close(kq);
            return ParentWatch::AlreadyDead;
        }
        ParentWatch::Watched(kq)
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn open_parent_watch() -> ParentWatch {
    let ppid = unsafe { libc::getppid() };
    if ppid <= 1 {
        ParentWatch::AlreadyDead
    } else {
        ParentWatch::PollPpid(ppid)
    }
}

#[cfg(unix)]
fn run_git_watched_group(
    git_bin: &Path,
    args: &[OsString],
    stdin_payload: Option<&[u8]>,
    watch_parent: bool,
    timeout: Option<Duration>,
    exec_fallback_args: Option<&[OsString]>,
) -> i32 {
    let own_pgrp = !has_any_tty();
    let parent = if watch_parent && own_pgrp {
        parent_watch()
    } else {
        ParentWatch::Unsupported
    };
    // Claim supervision ownership atomically; if `zgit-ppid` already won stage `2` and is reaping,
    // wait for it to finish exiting `143` instead of spawning a new child process group!
    if ORPHAN_STAGE
        .compare_exchange(0, 1, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
        .is_err()
        && ORPHAN_STAGE.load(AtomicOrdering::Acquire) == 2
    {
        loop {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let (parent_ignored_int, parent_ignored_quit) = install_supervisor_signal_handlers(own_pgrp);

    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(args);
    if watch_parent && own_pgrp && env::var_os("GIT_TERMINAL_PROMPT").is_none() {
        cmd.env("GIT_TERMINAL_PROMPT", "0");
    }
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::inherit()
    })
    .stdout(Stdio::inherit())
    .stderr(Stdio::inherit());
    configure_child_pre_exec_tty(
        &mut cmd,
        own_pgrp,
        !own_pgrp && !parent_ignored_int,
        !own_pgrp && !parent_ignored_quit,
    );

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if (e.kind() == std::io::ErrorKind::WouldBlock
                || matches!(
                    e.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)
                ))
                && let Some(fb) = exec_fallback_args
            {
                unsafe {
                    if !own_pgrp && !parent_ignored_int {
                        libc::signal(libc::SIGINT, libc::SIG_DFL);
                    }
                    if !own_pgrp && !parent_ignored_quit {
                        libc::signal(libc::SIGQUIT, libc::SIG_DFL);
                    }
                }
                direct_exec_git(git_bin, fb, None);
            }
            let _ = writeln!(
                std::io::stderr(),
                "zgit: failed to spawn {}: {e}",
                git_bin.display()
            );
            return 127;
        }
    };
    let child_pid = child.id() as libc::pid_t;
    let Some(payload) = stdin_payload else {
        return supervise_child_loop(&mut child, child_pid, own_pgrp, parent, timeout, None);
    };
    if payload.is_empty() {
        drop(child.stdin.take());
        return supervise_child_loop(&mut child, child_pid, own_pgrp, parent, timeout, None);
    }

    let inline_holder = Mutex::new(child.stdin.take());
    std::thread::scope(|s| {
        let mut inline_stdin: Option<(std::process::ChildStdin, &[u8])> = None;
        // Prefer non-blocking inline feeding inside `supervise_child_loop` when a helper
        // thread cannot be spawned (`RLIMIT_NPROC`).
        let spawned = std::thread::Builder::new().spawn_scoped(s, || {
            if let Ok(mut g) = inline_holder.lock()
                && let Some(mut w) = g.take()
            {
                let _ = w.write_all(payload);
            }
        });
        if spawned.is_err()
            && let Ok(mut g) = inline_holder.lock()
            && let Some(w) = g.take()
        {
            use std::os::fd::AsRawFd;
            unsafe {
                let fd = w.as_raw_fd();
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
            inline_stdin = Some((w, payload));
        }
        supervise_child_loop(
            &mut child,
            child_pid,
            own_pgrp,
            parent,
            timeout,
            inline_stdin,
        )
    })
}

#[cfg(unix)]
fn supervise_child_loop(
    child: &mut Child,
    child_pid: libc::pid_t,
    own_pgrp: bool,
    parent: ParentWatch,
    stall_limit: Option<Duration>,
    mut inline_stdin: Option<(std::process::ChildStdin, &[u8])>,
) -> i32 {
    let mut deadline = stall_limit.map(|d| Instant::now() + d);
    let mut moved = (0, 0);
    let mut orphan =
        (parent == ParentWatch::AlreadyDead).then(|| OrphanOutput::new(child_pid as u32));
    #[cfg(target_os = "linux")]
    let child_pidfd: Option<libc::c_int> = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, child_pid, 0 as libc::c_uint);
        (fd >= 0).then_some(fd as libc::c_int)
    };
    #[cfg(target_os = "macos")]
    let child_pidfd: Option<libc::c_int> = unsafe {
        let kq = libc::kqueue();
        if kq < 0 {
            None
        } else {
            let fl = libc::fcntl(kq, libc::F_GETFD);
            if fl >= 0 {
                let _ = libc::fcntl(kq, libc::F_SETFD, fl | libc::FD_CLOEXEC);
            }
            let kev = libc::kevent {
                ident: child_pid as libc::uintptr_t,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD | libc::EV_ONESHOT,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            if libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) < 0 {
                libc::close(kq);
                None
            } else {
                Some(kq)
            }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let child_pidfd: Option<libc::c_int> = None;
    let sigchld_rfd = if child_pidfd.is_none() {
        sigchld_self_pipe_read_fd()
    } else {
        None
    };
    let child_wait_fd = child_pidfd.or(sigchld_rfd);

    let mut idle_poll_ms: libc::c_int = 1;
    let mut killed_by_sig: Option<libc::c_int> = None;
    let code = loop {
        if let Some((mut sin, rem)) = inline_stdin.take() {
            match sin.write(rem) {
                Ok(n) if n < rem.len() => inline_stdin = Some((sin, &rem[n..])),
                Ok(_) => drop(sin),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    inline_stdin = Some((sin, rem));
                }
                Err(_) => drop(sin),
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
        let sig = FORWARDED_SIGNAL.swap(0, AtomicOrdering::Relaxed);
        if sig != 0 {
            terminate_target(child_pid, sig, own_pgrp);
            let _ = terminate_with_signal_grace(child, child_pid, sig, own_pgrp, 128 + sig);
            killed_by_sig = Some(sig);
            break 128 + sig;
        }
        if let Some(limit) = stall_limit {
            let mut queued: libc::c_int = 0;
            unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::FIONREAD, &mut queued) };
            let now = (queued, proc_cpu_and_io(child_pid as u32));
            if now != moved
                || has_running_helper(child_pid as u32)
                || proc_in_disk_sleep(child_pid as u32)
            {
                moved = now;
                deadline = Some(Instant::now() + limit);
            }
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            crate::stats::record_orphan_reap();
            break terminate_and_reap(child, child_pid, own_pgrp, 143);
        }
        if orphan.is_none()
            && let ParentWatch::PollPpid(orig_ppid) = parent
            && unsafe { libc::getppid() } != orig_ppid
        {
            orphan = Some(OrphanOutput::new(child_pid as u32));
        }
        if orphan.as_mut().is_some_and(OrphanOutput::is_abandoned) {
            crate::stats::record_orphan_reap();
            break terminate_and_reap(child, child_pid, own_pgrp, 143);
        }

        let wait_ms: libc::c_int = match (child_wait_fd, deadline) {
            (Some(_), Some(dl)) => dl
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 250) as libc::c_int,
            (Some(_), None) if orphan.is_some() => ORPHAN_TICK.as_millis() as libc::c_int,
            (Some(_), None) if matches!(parent, ParentWatch::PollPpid(_)) => 50,
            (Some(_), None) => 250,
            (None, _) => {
                let cur = idle_poll_ms;
                idle_poll_ms = (idle_poll_ms * 2).min(15);
                cur
            }
        };

        let mut pfds = [
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        let mut nfds = 0usize;
        // A dead parent's fd stays readable forever, so stop polling it once seen.
        let watching_parent = match parent {
            ParentWatch::Watched(pfd) if orphan.is_none() => {
                pfds[nfds].fd = pfd;
                nfds += 1;
                true
            }
            _ => false,
        };
        if let Some(cfd) = child_wait_fd {
            pfds[nfds].fd = cfd;
            nfds += 1;
        }
        if let Some((ref sin, _)) = inline_stdin {
            use std::os::fd::AsRawFd;
            pfds[nfds].fd = sin.as_raw_fd();
            pfds[nfds].events = libc::POLLOUT;
            nfds += 1;
        }
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            continue;
        }
        if nfds > 0 {
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, wait_ms) };
            if rc > 0 && watching_parent && (pfds[0].revents & libc::POLLIN) != 0 {
                orphan = Some(OrphanOutput::new(child_pid as u32));
            }
        } else {
            std::thread::sleep(Duration::from_millis(wait_ms as u64));
        }
    };
    drop(inline_stdin);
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

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    unsafe extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *mut std::ffi::c_void,
            lp_name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn SetInformationJobObject(
            h_job: *mut std::ffi::c_void,
            job_object_information_class: i32,
            lp_job_object_information: *const std::ffi::c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(
            h_job: *mut std::ffi::c_void,
            h_process: *mut std::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    // Intentionally kept open for the lifetime of the `zgit` process so Windows closes the job
    // handle on `zgit` exit/crash and atomically terminates any orphaned `git` child tree.
    static WIN_JOB: OnceLock<usize> = OnceLock::new();
    let job_addr = *WIN_JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if h.is_null() {
            return 0;
        }
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let info_len =
            u32::try_from(std::mem::size_of::<JobObjectExtendedLimitInformation>()).unwrap_or(0);
        let ok = SetInformationJobObject(
            h,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&info as *const JobObjectExtendedLimitInformation).cast(),
            info_len,
        );
        if ok == 0 {
            let _ = CloseHandle(h);
            return 0;
        }
        h as usize
    });
    if job_addr != 0 {
        unsafe {
            let _ =
                AssignProcessToJobObject(job_addr as *mut std::ffi::c_void, child.as_raw_handle());
        }
    }
}

#[cfg(all(windows, not(target_pointer_width = "64")))]
fn attach_child_to_kill_on_close_job(_child: &std::process::Child) {}

#[cfg(not(unix))]
fn run_git_watched_group(
    git_bin: &Path,
    args: &[OsString],
    stdin_payload: Option<&[u8]>,
    _watch_parent: bool,
    _timeout: Option<Duration>,
    exec_fallback_args: Option<&[OsString]>,
) -> i32 {
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.args(args)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(fb) = exec_fallback_args {
                direct_exec_git(git_bin, fb, None);
            }
            let _ = writeln!(
                std::io::stderr(),
                "zgit: failed to spawn {}: {e}",
                git_bin.display()
            );
            return 127;
        }
    };
    #[cfg(windows)]
    attach_child_to_kill_on_close_job(&child);
    let h = Mutex::new(child.stdin.take());
    let status = std::thread::scope(|s| {
        if let Some(payload) = stdin_payload
            && std::thread::Builder::new()
                .spawn_scoped(s, || {
                    if let Ok(mut g) = h.lock()
                        && let Some(mut w) = g.take()
                    {
                        let _ = w.write_all(payload);
                    }
                })
                .is_err()
            && let Ok(mut g) = h.lock()
            && let Some(mut w) = g.take()
        {
            let _ = w.write_all(payload);
        }
        child.wait()
    });
    status.map(propagate_exit_status).unwrap_or(1)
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
fn terminate_with_signal_grace(
    child: &mut Child,
    pid: libc::pid_t,
    initial_sig: libc::c_int,
    own_pgrp: bool,
    rc: i32,
) -> i32 {
    terminate_target(pid, initial_sig, own_pgrp);
    // Give `git` up to 1.5s on forwarded signals (`SIGINT`/`SIGTERM`/`SIGHUP`) to run its
    // `atexit`/signal lockfile cleanup (`unlink(.git/index.lock)`) before escalating to `SIGKILL`.
    for _ in 0..150 {
        if let Ok(Some(_)) = child.try_wait() {
            return rc;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    terminate_target(pid, libc::SIGKILL, own_pgrp);
    let _ = child.wait();
    rc
}

#[cfg(unix)]
fn terminate_and_reap(child: &mut Child, pid: libc::pid_t, own_pgrp: bool, rc: i32) -> i32 {
    terminate_target(pid, libc::SIGTERM, own_pgrp);
    for _ in 0..150 {
        if let Ok(Some(_)) = child.try_wait() {
            return rc;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    terminate_target(pid, libc::SIGKILL, own_pgrp);
    let _ = child.wait();
    rc
}

#[cfg(unix)]
fn reraise_fatal_signal(sig: libc::c_int) -> ! {
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, sig);
        let _ = libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
        libc::raise(sig);
    }
    std::process::exit(128 + sig)
}

fn propagate_exit_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            #[cfg(target_os = "linux")]
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 0);
            }
            #[cfg(target_os = "macos")]
            unsafe {
                let zero = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
            }
            reraise_fatal_signal(sig);
        }
    }
    1
}

#[cfg(unix)]
pub fn write_all_patient<W: Write>(w: &mut W, mut buf: &[u8], fd: i32) -> std::io::Result<()> {
    while !buf.is_empty() {
        match w.write(buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                if fd == libc::STDOUT_FILENO {
                    note_stdout_bytes_written(n);
                }
                buf = &buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => unsafe {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                if libc::poll(&mut pfd, 1, -1) < 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    return Err(e);
                }
            },
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn flush_patient<W: Write>(w: &mut W, fd: i32) -> std::io::Result<()> {
    loop {
        match w.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => unsafe {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                if libc::poll(&mut pfd, 1, -1) < 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    return Err(e);
                }
            },
            Err(e) => return Err(e),
        }
    }
}

/// Writes `bytes` directly to `STDOUT_FILENO` without intermediate user-space buffering.
/// If a non-`EPIPE` error occurs before a single byte is written (e.g. `/dev/full` `ENOSPC`),
/// returns `None` so the caller can fall through to stock `git` for exact per-subcommand error text & exit code.
pub fn try_write_stdout_raw_or_fallback(bytes: &[u8]) -> Option<i32> {
    #[cfg(unix)]
    {
        let mut written = 0usize;
        while written < bytes.len() {
            let rem = &bytes[written..];
            // Write in 64 KiB pipe-sized slices so `STDOUT_BYTES_WRITTEN` advances continuously
            // while a slow reader drains a multi-megabyte blob on macOS/BSD blocking pipes.
            let chunk = rem.len().min(64 * 1024);
            let n = unsafe { libc::write(libc::STDOUT_FILENO, rem.as_ptr().cast(), chunk) };
            if n > 0 {
                note_stdout_bytes_written(n as usize);
                written += n as usize;
                continue;
            }
            if n == 0 {
                return if written == 0 { None } else { Some(128) };
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => unsafe {
                    let mut pfd = libc::pollfd {
                        fd: libc::STDOUT_FILENO,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    if libc::poll(&mut pfd, 1, -1) < 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                    {
                        return if written == 0 { None } else { Some(128) };
                    }
                },
                Some(libc::EPIPE) => return Some(141),
                _ => {
                    if written == 0 {
                        return None;
                    }
                    let full = err.to_string();
                    let msg = full.split(" (os error ").next().unwrap_or(&full);
                    let _ = writeln!(std::io::stderr(), "fatal: write error: {msg}");
                    return Some(128);
                }
            }
        }
        Some(0)
    }
    #[cfg(not(unix))]
    {
        let mut out = std::io::stdout().lock();
        let mut written = 0usize;
        while written < bytes.len() {
            match out.write(&bytes[written..]) {
                Ok(0) => {
                    return if written == 0 { None } else { Some(128) };
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Some(141),
                Err(e) => {
                    if written == 0 {
                        return None;
                    }
                    let _ = writeln!(std::io::stderr(), "fatal: write error: {e}");
                    return Some(128);
                }
            }
        }
        match out.flush() {
            Ok(()) => Some(0),
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Some(141),
            Err(e) => {
                if written == 0 {
                    return None;
                }
                let _ = writeln!(std::io::stderr(), "fatal: write error: {e}");
                Some(128)
            }
        }
    }
}

pub(crate) fn stdout_and_stderr_share_target() -> bool {
    #[cfg(unix)]
    unsafe {
        let mut s1: libc::stat = std::mem::zeroed();
        let mut s2: libc::stat = std::mem::zeroed();
        libc::fstat(libc::STDOUT_FILENO, &mut s1) == 0
            && libc::fstat(libc::STDERR_FILENO, &mut s2) == 0
            && s1.st_dev == s2.st_dev
            && s1.st_ino == s2.st_ino
            && (s1.st_mode & libc::S_IFMT) != libc::S_IFCHR
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn has_special_fifo_or_device_arg(args: &[OsString]) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    let mut eff_cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" || b == b"--" {
            break;
        }
        if b == b"-C" {
            if let Some(d) = args.get(i + 1) {
                let p = Path::new(d);
                eff_cwd = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    eff_cwd.join(p)
                };
            }
            i += 2;
            continue;
        }
        if b.starts_with(b"-C") && b.len() > 2 {
            let sub = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(&b[2..]) };
            let p = Path::new(sub);
            eff_cwd = if p.is_absolute() {
                p.to_path_buf()
            } else {
                eff_cwd.join(p)
            };
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-c" | b"--git-dir" | b"--work-tree" | b"--namespace" | b"--config-env"
        ) {
            i += 2;
            continue;
        }
        i += 1;
    }

    let check_path = |cand: &Path| -> bool {
        let resolved = if cand.is_absolute() {
            cand.to_path_buf()
        } else {
            eff_cwd.join(cand)
        };
        fs::metadata(&resolved).is_ok_and(|m| {
            let ft = m.file_type();
            ft.is_fifo() || ft.is_char_device() || ft.is_socket()
        })
    };

    for a in args.get(i + 1..).unwrap_or(&[]) {
        let b = a.as_encoded_bytes();
        if b.is_empty() {
            continue;
        }
        if b.starts_with(b"-") {
            if let Some(eq) = b.iter().position(|&c| c == b'=') {
                let rhs = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(&b[eq + 1..]) };
                if check_path(Path::new(rhs)) {
                    return true;
                }
            } else if b.len() > 2 && matches!(b[1], b'O' | b'f') {
                let rhs = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(&b[2..]) };
                if check_path(Path::new(rhs)) {
                    return true;
                }
            }
            continue;
        }
        if check_path(Path::new(a)) {
            return true;
        }
    }
    false
}

#[cfg(not(unix))]
fn has_special_fifo_or_device_arg(_args: &[OsString]) -> bool {
    false
}

fn replay_flight_output(code: i32, out_b: &[u8], err_b: &[u8]) -> i32 {
    crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_FOLLOWER);
    reset_sigpipe_default();
    #[cfg(unix)]
    {
        let write_stream = |bytes: &[u8], is_err: bool| -> std::io::Result<()> {
            if bytes.is_empty() {
                return Ok(());
            }
            if is_err {
                let mut el = std::io::stderr().lock();
                write_all_patient(&mut el, bytes, libc::STDERR_FILENO)
                    .and_then(|()| flush_patient(&mut el, libc::STDERR_FILENO))
            } else {
                let mut ol = std::io::stdout().lock();
                write_all_patient(&mut ol, bytes, libc::STDOUT_FILENO)
                    .and_then(|()| flush_patient(&mut ol, libc::STDOUT_FILENO))
            }
        };
        let out_res = if !err_b.is_empty() && !out_b.is_empty() && err_b.len() > 4096 {
            // Drain stderr and stdout concurrently when stderr exceeds 4 KiB so a caller that
            // reads stdout to EOF before draining stderr can never deadlock on a full pipe.
            std::thread::scope(|s| {
                let eh = s.spawn(|| write_stream(err_b, true));
                let or = write_stream(out_b, false);
                let _ = eh.join();
                or
            })
        } else {
            let _ = write_stream(err_b, true);
            write_stream(out_b, false)
        };
        if let Err(e) = out_res
            && e.kind() == std::io::ErrorKind::BrokenPipe
        {
            return 141;
        }
    }
    #[cfg(not(unix))]
    {
        if !err_b.is_empty() && !out_b.is_empty() && err_b.len() > 4096 {
            std::thread::scope(|s| {
                let eh = s.spawn(|| {
                    let _ = std::io::stderr().write_all(err_b);
                });
                let _ = std::io::stdout().write_all(out_b);
                let _ = eh.join();
            });
        } else {
            let _ = std::io::stderr().write_all(err_b);
            let _ = std::io::stdout().write_all(out_b);
        }
    }
    code
}

#[cfg(unix)]
fn any_git_trace_enabled() -> bool {
    unsafe {
        unsafe extern "C" {
            static environ: *const *const libc::c_char;
        }
        let mut p = environ;
        if !p.is_null() {
            while !(*p).is_null() {
                let raw = std::ffi::CStr::from_ptr(*p).to_bytes();
                if let Some(eq) = raw.iter().position(|&c| c == b'=') {
                    let (k, v) = (&raw[..eq], &raw[eq + 1..]);
                    if k.starts_with(b"GIT_TRACE")
                        && !v.is_empty()
                        && v != b"0"
                        && !v.eq_ignore_ascii_case(b"false")
                    {
                        return true;
                    }
                }
                p = p.add(1);
            }
        }
        false
    }
}

#[cfg(unix)]
fn has_explicit_paginate_arg(args: &[OsString]) -> bool {
    for a in args {
        let b = a.as_encoded_bytes();
        if b == b"--" {
            break;
        }
        if b == b"-p" || b == b"--paginate" {
            return true;
        }
    }
    false
}

fn is_pipe_singleflight_eligible(args: &[OsString]) -> bool {
    #[cfg(unix)]
    {
        env::var_os("ZGIT_NO_GUARD").is_none()
            && !has_stdio_tty()
            && stdout_is_pipe_or_socket()
            && !signal_is_ignored(libc::SIGINT)
            && !signal_is_ignored(libc::SIGHUP)
            && env::current_dir().is_ok()
            && env::var_os("GIT_EXTERNAL_DIFF").is_none()
            && !any_git_trace_enabled()
            && !has_explicit_paginate_arg(args)
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        false
    }
}

pub fn run_empty_tree_diff_singleflight(git_bin: &Path, args: &[OsString]) -> i32 {
    let fallback_supervised = || -> i32 {
        if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
            crate::tools::report_executed_route("guarded-passthrough");
        }
        run_git_supervised(git_bin, args, None)
    };
    #[cfg(unix)]
    let already_orphaned = parent_watch() == ParentWatch::AlreadyDead;
    #[cfg(not(unix))]
    let already_orphaned = false;
    if already_orphaned || !is_pipe_singleflight_eligible(args) {
        return fallback_supervised();
    }
    let Some(sf_dir) = cache_root_dir().map(|d| d.join("singleflight")) else {
        return fallback_supervised();
    };

    let (key_hash, stripe) = compute_singleflight_hash_and_stripe(git_bin, args);
    // Fast uncontended solo lane (`99.96%` of calls): if no call is currently running in this
    // stripe (`slot_a.lock` free), hold `slot_a.lock` and run supervised `git` directly with zero
    // extra threads, zero `stat` scans, and zero `.flight` disk writes!
    let active_lock_path = sf_dir.join(format!("slot_{stripe:03x}_a.lock"));
    let open_slot_a = open_private_rw(&active_lock_path, false).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            create_private_dir_all(&sf_dir)?;
            open_private_rw(&active_lock_path, false)
        } else {
            Err(e)
        }
    });
    let Ok(active_lock) = open_slot_a else {
        return fallback_supervised();
    };
    if active_lock.try_lock().is_ok() {
        if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
            crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_LEADER);
        }
        let timeout = configured_timeout();
        let headless = is_synchronous_headless_stream();
        let code = run_git_watched_group(git_bin, args, None, headless, timeout, Some(args));
        drop(active_lock);
        return code;
    }
    drop(active_lock);

    if stdout_and_stderr_share_target() || has_special_fifo_or_device_arg(args) {
        return fallback_supervised();
    }
    arm_process_orphan_guard();
    #[cfg(unix)]
    let _ = install_supervisor_signal_handlers(!has_any_tty());

    let Some(pre_stamp) = quick_repo_state_stamp(args) else {
        return fallback_supervised();
    };
    let key = format!("{key_hash:032x}_{pre_stamp:016x}");
    let data_path = sf_dir.join(format!("{key}.flight"));
    let arrival = monotonic_nanos();

    // Independent 12-bit batch stripe (`batch_<3hex>.lock`, 4,096 bounded lockfiles, zero unlinks)
    // orthogonal to `slot_a`'s 10-bit stripe (`1 / 4,194,304` joint collision rate) so unrelated
    // commands never head-of-line block each other AND `singleflight/` never leaks lockfile inodes!
    let b_stripe = (((key_hash >> 64) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 52) as u16;
    let batch_lock_path = sf_dir.join(format!("batch_{b_stripe:03x}.lock"));
    let Ok(lock_file) = open_private_rw(&batch_lock_path, false) else {
        return fallback_supervised();
    };
    let custom_timeout = configured_timeout();
    let deadline = Instant::now() + custom_timeout.unwrap_or(Duration::from_secs(60));
    loop {
        #[cfg(unix)]
        {
            let sig = take_forwarded_signal();
            if sig != 0 {
                reraise_forwarded_signal(sig);
            }
        }
        if lock_file.try_lock().is_ok() {
            if let Some((code, body, out_len)) =
                read_linearizable_flight(&sf_dir, &data_path, &key, arrival)
            {
                drop(lock_file);
                return replay_flight_output(code, &body[..out_len], &body[out_len..]);
            }
            // Brief 1.1ms micro-batch window so siblings launched in the same burst record `arrival`
            // before `started_mono` and coalesce onto this single storm leader (`30k`-file bursts!).
            std::thread::sleep(Duration::from_micros(1_100));
            if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
                crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_LEADER);
            }
            return execute_singleflight_leader(
                git_bin, args, &sf_dir, &data_path, &key, pre_stamp, lock_file,
            );
        }

        // Another storm leader currently holds `LOCK_EX` on `slot_b.lock`: poll `try_lock_shared`
        // with bounded exponential backoff (cap 8ms -> ~0.01% CPU) so followers honor `deadline`
        // AND respond promptly to `SIGTERM`/`SIGINT` instead of hanging inside blocking `flock`.
        let mut backoff_us = 100u64;
        while lock_file.try_lock_shared().is_err() {
            #[cfg(unix)]
            {
                let sig = take_forwarded_signal();
                if sig != 0 {
                    reraise_forwarded_signal(sig);
                }
            }
            if Instant::now() >= deadline {
                return fallback_supervised();
            }
            std::thread::sleep(Duration::from_micros(backoff_us));
            backoff_us = (backoff_us * 2).min(8_000);
        }
        let _ = lock_file.unlock();
        if let Some((code, body, out_len)) =
            read_linearizable_flight(&sf_dir, &data_path, &key, arrival)
        {
            return replay_flight_output(code, &body[..out_len], &body[out_len..]);
        }
        if Instant::now() >= deadline {
            return fallback_supervised();
        }
    }
}

fn boot_session_nonce() -> u64 {
    static BOOT: OnceLock<u64> = OnceLock::new();
    *BOOT.get_or_init(|| {
        #[cfg(target_os = "linux")]
        if let Ok(b) = fs::read("/proc/sys/kernel/random/boot_id") {
            return fnv1a_128(&b) as u64;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            let mut buf = [0u8; 64];
            let mut len = buf.len();
            if libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            ) == 0
                && len > 0
            {
                return fnv1a_128(&buf[..len.min(buf.len())]) as u64;
            }
            let mut tv: libc::timeval = std::mem::zeroed();
            let mut tv_len = std::mem::size_of::<libc::timeval>();
            if libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                (&mut tv as *mut libc::timeval).cast(),
                &mut tv_len,
                std::ptr::null_mut(),
                0,
            ) == 0
            {
                let mut raw = [0u8; 16];
                raw[..8].copy_from_slice(&(tv.tv_sec as i64).to_le_bytes());
                raw[8..].copy_from_slice(&(tv.tv_usec as i64).to_le_bytes());
                return fnv1a_128(&raw) as u64;
            }
        }
        0
    })
}

fn hash_file_meta_into(acc: &mut Vec<u8>, p: &Path) {
    if let Ok(cm) = fs::metadata(p) {
        acc.extend_from_slice(&cm.len().to_le_bytes());
        if let Ok(mt) = cm.modified()
            && let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH)
        {
            acc.extend_from_slice(&d.as_nanos().to_le_bytes());
        }
    }
}

fn hash_index_tail_into(acc: &mut Vec<u8>, idx_path: &Path) {
    use std::io::Seek as _;
    let Ok(mut f) = File::open(idx_path) else {
        return;
    };
    let Ok(im) = f.metadata() else {
        return;
    };
    let len = im.len();
    acc.extend_from_slice(&len.to_le_bytes());
    // Every Git index ends with a 20-byte SHA-1 checksum over the entire index body: reading just
    // the trailing 20 bytes catches same-size blob/mode edits (`git add`) while staying invariant
    // across read-only stat-cache refreshes that leave staged content identical!
    if len >= 20 && f.seek(std::io::SeekFrom::End(-20)).is_ok() {
        let mut tail = [0u8; 20];
        if f.read_exact(&mut tail).is_ok() {
            acc.extend_from_slice(&tail);
        }
    }
}

/// Returns `(depends_on_worktree, enumerates_untracked_dirs)` under a strictly conservative
/// allowlist so no command that inspects working-tree files or untracked directories can ever
/// reuse a singleflight entry after a live filesystem edit.
fn singleflight_worktree_mode(args: &[OsString]) -> (bool, bool) {
    let mut idx = 0usize;
    while idx < args.len() {
        let b = args[idx].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        if matches!(
            b,
            b"-C" | b"--git-dir" | b"--work-tree" | b"-c" | b"--namespace" | b"--config-env"
        ) {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    let Some(sub) = args.get(idx).map(|a| a.as_encoded_bytes()) else {
        return (true, true);
    };
    let pre_dd: Vec<&[u8]> = args[idx + 1..]
        .iter()
        .map(|a| a.as_encoded_bytes())
        .take_while(|&b| b != b"--")
        .collect();
    match sub {
        b"ls-files" => {
            let has_others = pre_dd.iter().any(|&b| {
                matches!(b, b"-o" | b"--others")
                    || (b.len() >= 2 && b[0] == b'-' && b[1] != b'-' && b[1..].contains(&b'o'))
            });
            if has_others {
                return (true, true);
            }
            let cached_only = pre_dd.iter().all(|&b| {
                !b.starts_with(b"-")
                    || matches!(
                        b,
                        b"-c"
                            | b"--cached"
                            | b"-s"
                            | b"--stage"
                            | b"-z"
                            | b"-t"
                            | b"-v"
                            | b"--full-name"
                            | b"--deduplicate"
                            | b"--abbrev"
                            | b"--eol"
                    )
                    || b.starts_with(b"--abbrev=")
            });
            (!cached_only, false)
        }
        b"status" => {
            let untracked_off = pre_dd
                .iter()
                .any(|&b| matches!(b, b"-uno" | b"--untracked-files=no"));
            (true, !untracked_off)
        }
        b"diff" => {
            let is_cached = pre_dd
                .iter()
                .any(|&b| matches!(b, b"--cached" | b"--staged"))
                && !pre_dd
                    .iter()
                    .any(|&b| b == b"--no-index" || b.starts_with(b"--output"));
            (!is_cached, false)
        }
        _ => (true, false),
    }
}

fn hash_meta_full_into(acc: &mut Vec<u8>, p: &Path) {
    match fs::symlink_metadata(p) {
        Ok(cm) => {
            acc.push(1);
            acc.extend_from_slice(&cm.len().to_le_bytes());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                acc.extend_from_slice(&cm.mode().to_le_bytes());
                acc.extend_from_slice(&cm.ino().to_le_bytes());
                acc.extend_from_slice(&cm.mtime().to_le_bytes());
                acc.extend_from_slice(&cm.mtime_nsec().to_le_bytes());
                acc.extend_from_slice(&cm.ctime().to_le_bytes());
                acc.extend_from_slice(&cm.ctime_nsec().to_le_bytes());
            }
            #[cfg(not(unix))]
            if let Ok(mt) = cm.modified()
                && let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH)
            {
                acc.extend_from_slice(&d.as_nanos().to_le_bytes());
            }
        }
        Err(_) => acc.push(0),
    }
}

fn hash_small_file_contents_into(acc: &mut Vec<u8>, p: &Path, cap: usize) {
    hash_meta_full_into(acc, p);
    if let Ok(b) = crate::sys::read_bounded_regular_file(p, cap) {
        acc.extend_from_slice(&(b.len() as u32).to_le_bytes());
        acc.extend_from_slice(&b);
    }
}

fn hash_loose_refs_bounded(acc: &mut Vec<u8>, refs_root: &Path, remaining: &mut usize) -> bool {
    let mut q: std::collections::VecDeque<PathBuf> = std::collections::VecDeque::new();
    if !refs_root.exists() {
        return true;
    }
    q.push_back(refs_root.to_path_buf());
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs = 0usize;
    while let Some(dir) = q.pop_front() {
        dirs += 1;
        if dirs > 128 {
            return false;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            return false;
        };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else {
                return false;
            };
            if ft.is_dir() {
                q.push_back(ent.path());
            } else {
                if *remaining == 0 {
                    return false;
                }
                *remaining -= 1;
                files.push(ent.path());
            }
        }
    }
    files.sort();
    for fp in files {
        acc.extend_from_slice(fp.as_os_str().as_encoded_bytes());
        acc.push(0);
        hash_small_file_contents_into(acc, &fp, 256);
    }
    true
}

fn stamp_untracked_worktree_dirs_bounded(acc: &mut Vec<u8>, wt_root: &Path) -> bool {
    const MAX_WT_DIRS: usize = 256;
    const MAX_WT_ENTRIES: usize = 4_096;
    let mut q: std::collections::VecDeque<PathBuf> = std::collections::VecDeque::new();
    q.push_back(wt_root.to_path_buf());
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut entries = 0usize;
    while let Some(dir) = q.pop_front() {
        if dirs.len() >= MAX_WT_DIRS {
            return false;
        }
        dirs.push(dir.clone());
        let Ok(rd) = fs::read_dir(&dir) else {
            return false;
        };
        for ent in rd.flatten() {
            if ent.file_name().as_encoded_bytes() == b".git" {
                continue;
            }
            entries += 1;
            if entries > MAX_WT_ENTRIES {
                return false;
            }
            let Ok(ft) = ent.file_type() else {
                return false;
            };
            if ft.is_dir() {
                q.push_back(ent.path());
            }
        }
    }
    dirs.sort();
    for d in dirs {
        acc.extend_from_slice(d.as_os_str().as_encoded_bytes());
        acc.push(0);
        hash_meta_full_into(acc, &d);
        hash_small_file_contents_into(acc, &d.join(".gitignore"), 65_536);
    }
    true
}

fn stamp_worktree_via_dircache(
    acc: &mut Vec<u8>,
    idx_path: &Path,
    wt_root: &Path,
    needs_untracked_dirs: bool,
) -> bool {
    const MAX_STAMP_ENTRIES: usize = 4_096;
    const MAX_STAMP_DIRS: usize = 256;

    hash_meta_full_into(acc, wt_root);
    let Ok(bytes_buf) = crate::sys::read_bounded_regular_file(idx_path, 32 * 1024 * 1024) else {
        return false;
    };
    let bytes = &bytes_buf[..];
    if bytes.len() < 32 || &bytes[0..4] != b"DIRC" {
        return false;
    }
    let ver = crate::sys::be_u32(bytes, 4);
    let count = crate::sys::be_u32(bytes, 8) as usize;
    let end = bytes.len() - 20;
    if !matches!(ver, 2..=4) || count > MAX_STAMP_ENTRIES || count > (end - 12) / 62 {
        return false;
    }
    let mut pos = 12usize;
    let mut prev_path: Vec<u8> = Vec::new();
    let mut seen_dirs: std::collections::HashSet<Vec<u8>> =
        std::collections::HashSet::with_capacity(64);

    let mut visit_rel_path = |rel_b: &[u8]| -> bool {
        let Some(rel_p) = crate::sys::path_from_os_bytes(rel_b) else {
            return false;
        };
        let joined = wt_root.join(rel_p);
        if rel_b == b".gitignore"
            || rel_b.ends_with(b"/.gitignore")
            || rel_b == b".gitattributes"
            || rel_b.ends_with(b"/.gitattributes")
        {
            hash_small_file_contents_into(acc, &joined, 65_536);
        } else {
            hash_meta_full_into(acc, &joined);
        }
        let mut slash_scan = rel_b;
        while let Some(slash) = slash_scan.iter().rposition(|&c| c == b'/') {
            let parent_b = &slash_scan[..slash];
            slash_scan = parent_b;
            if parent_b.is_empty() || seen_dirs.contains(parent_b) {
                break;
            }
            if seen_dirs.len() >= MAX_STAMP_DIRS {
                return false;
            }
            seen_dirs.insert(parent_b.to_vec());
            if let Some(dir_p) = crate::sys::path_from_os_bytes(parent_b) {
                hash_meta_full_into(acc, &wt_root.join(dir_p));
            }
        }
        true
    };

    for _ in 0..count {
        if pos + 62 > end {
            return false;
        }
        let mode = crate::sys::be_u32(bytes, pos + 24);
        if (mode & 0o170000) == 0o160000 {
            // Repositories with gitlink/submodule entries decline contended singleflight sharing
            // so dirty submodule worktree changes can never serve stale status/diff output.
            return false;
        }
        let flags = crate::sys::be_u16(bytes, pos + 60);
        let extended = ver >= 3 && (flags & 0x4000) != 0;
        let hdr_len = if extended { 64usize } else { 62usize };
        if pos + hdr_len > end {
            return false;
        }
        if ver <= 3 {
            let path_start = pos + hdr_len;
            let name_len_hint = (flags & 0x0fff) as usize;
            let rel_nul = if name_len_hint < 0x0fff {
                if path_start + name_len_hint >= end || bytes[path_start + name_len_hint] != 0 {
                    return false;
                }
                name_len_hint
            } else {
                let Some(n) = bytes[path_start..end].iter().position(|&b| b == 0) else {
                    return false;
                };
                n
            };
            if !visit_rel_path(&bytes[path_start..path_start + rel_nul]) {
                return false;
            }
            let entry_len = (hdr_len + rel_nul + 8) & !7;
            let Some(np) = pos.checked_add(entry_len).filter(|&np| np <= end) else {
                return false;
            };
            pos = np;
        } else {
            let mut cur = pos + hdr_len;
            if cur >= end {
                return false;
            }
            let mut b = bytes[cur];
            cur += 1;
            let mut strip = (b & 0x7f) as usize;
            while (b & 0x80) != 0 {
                if cur >= end {
                    return false;
                }
                b = bytes[cur];
                cur += 1;
                let Some(s) = strip.checked_add(1).and_then(|s| s.checked_mul(128)) else {
                    return false;
                };
                strip = s | ((b & 0x7f) as usize);
            }
            if strip > prev_path.len() {
                return false;
            }
            let Some(rel_nul) = bytes[cur..end].iter().position(|&b| b == 0) else {
                return false;
            };
            let new_prefix_len = prev_path.len() - strip;
            prev_path.truncate(new_prefix_len);
            prev_path.extend_from_slice(&bytes[cur..cur + rel_nul]);
            if !visit_rel_path(&prev_path) {
                return false;
            }
            pos = cur + rel_nul + 1;
        }
    }
    while pos + 8 <= end {
        let sig = &bytes[pos..pos + 4];
        if sig == b"link" || sig == b"sdir" {
            return false;
        }
        let ext_len = crate::sys::be_u32(bytes, pos + 4) as usize;
        let Some(np) = pos.checked_add(8).and_then(|p| p.checked_add(ext_len)) else {
            break;
        };
        if np > end {
            break;
        }
        pos = np;
    }
    !needs_untracked_dirs || stamp_untracked_worktree_dirs_bounded(acc, wt_root)
}

/// Lightweight repo-identity + HEAD/refs/config/index-SHA1 (+ bounded worktree/dir/ignore) stamp
/// computed ONLY on the contended singleflight batch lane (zero syscalls on uncontended solo calls).
/// Returns `None` if a worktree-dependent command exceeds the fast stat budget so zero torn or
/// stale worktree snapshots can ever be published.
fn quick_repo_state_stamp(args: &[OsString]) -> Option<u64> {
    let orig_cwd = env::current_dir().ok()?;
    let mut base = orig_cwd.clone();
    if env::var_os("GIT_DIR").is_some()
        || env::var_os("GIT_WORK_TREE").is_some()
        || env::var_os("GIT_COMMON_DIR").is_some()
    {
        return None;
    }
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"--" || b == b"-" {
            break;
        }
        if b == b"-C" {
            if let Some(d) = args.get(i + 1)
                && !d.is_empty()
            {
                let p = Path::new(d);
                base = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base.join(p)
                };
            }
            i += 2;
        } else if b.starts_with(b"-C") && b.len() > 2 {
            let sub = crate::sys::path_from_os_bytes(&b[2..])?;
            base = if sub.is_absolute() {
                sub
            } else {
                base.join(sub)
            };
            i += 1;
        } else if b == b"--git-dir"
            || b.starts_with(b"--git-dir=")
            || b == b"--work-tree"
            || b.starts_with(b"--work-tree=")
        {
            return None;
        } else if matches!(b, b"-c" | b"--namespace" | b"--config-env") {
            i += 2;
        } else {
            i += 1;
        }
    }

    let (wt_dep, needs_untracked_dirs) = singleflight_worktree_mode(args);
    let mut discovered_wt: Option<PathBuf> = None;
    let mut cur = base.clone();
    let mut found = None;
    loop {
        let cand = cur.join(".git");
        if let Ok(m) = fs::metadata(&cand) {
            if m.is_dir() {
                discovered_wt = Some(cur.clone());
                found = Some(cand);
                break;
            } else if m.is_file()
                && let Ok(raw) = crate::sys::read_bounded_regular_file(&cand, 4096)
                && let Some(rest) = raw.strip_prefix(b"gitdir: ")
            {
                let trimmed = rest.trim_ascii_end();
                if let Ok(s) = std::str::from_utf8(trimmed) {
                    let p = Path::new(s);
                    discovered_wt = Some(cur.clone());
                    found = Some(if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        cur.join(p)
                    });
                    break;
                }
            }
        }
        if !cur.pop() {
            break;
        }
    }
    let git_dir = found?;

    let mut acc = Vec::with_capacity(512);
    acc.extend_from_slice(&boot_session_nonce().to_le_bytes());
    let canon_gd = fs::canonicalize(&git_dir).unwrap_or(git_dir);
    let canon_common = crate::sys::read_bounded_regular_file(&canon_gd.join("commondir"), 4096)
        .ok()
        .and_then(|raw| {
            let s = std::str::from_utf8(raw.trim_ascii_end()).ok()?;
            if s.is_empty() {
                return None;
            }
            let p = Path::new(s);
            let joined = if p.is_absolute() {
                p.to_path_buf()
            } else {
                canon_gd.join(p)
            };
            Some(fs::canonicalize(&joined).unwrap_or(joined))
        })
        .unwrap_or_else(|| canon_gd.clone());

    if let Ok(cfg_b) = crate::sys::read_bounded_regular_file(&canon_common.join("config"), 262_144)
        && cfg_b
            .windows(8)
            .any(|w| w.eq_ignore_ascii_case(b"worktree"))
        && cfg_b.windows(4).any(|w| w.eq_ignore_ascii_case(b"core"))
    {
        return None;
    }

    acc.extend_from_slice(canon_gd.as_os_str().as_encoded_bytes());
    acc.push(0);
    acc.extend_from_slice(canon_common.as_os_str().as_encoded_bytes());
    #[cfg(unix)]
    if let Ok(m) = fs::metadata(&canon_gd) {
        use std::os::unix::fs::MetadataExt;
        acc.extend_from_slice(&m.dev().to_le_bytes());
        acc.extend_from_slice(&m.ino().to_le_bytes());
    }
    hash_small_file_contents_into(&mut acc, &canon_gd.join("HEAD"), 512);
    hash_file_meta_into(&mut acc, &canon_gd.join("logs/HEAD"));
    let mut ref_budget = 256usize;
    if !hash_loose_refs_bounded(&mut acc, &canon_common.join("refs"), &mut ref_budget) {
        return None;
    }
    if canon_common != canon_gd {
        hash_file_meta_into(&mut acc, &canon_common.join("logs/HEAD"));
        if !hash_loose_refs_bounded(&mut acc, &canon_gd.join("refs"), &mut ref_budget) {
            return None;
        }
    }

    let idx_path = env::var_os("GIT_INDEX_FILE")
        .filter(|v| !v.is_empty())
        .map(|os| {
            let p = PathBuf::from(os);
            if p.is_absolute() { p } else { orig_cwd.join(p) }
        })
        .unwrap_or_else(|| canon_gd.join("index"));
    hash_index_tail_into(&mut acc, &idx_path);

    for rel in [
        "config",
        "packed-refs",
        "reftable/tables.list",
        "info/exclude",
        "info/attributes",
        "info/grafts",
        "shallow",
    ] {
        hash_file_meta_into(&mut acc, &canon_common.join(rel));
    }
    if canon_common != canon_gd {
        for rel in ["config.worktree", "info/attributes"] {
            hash_file_meta_into(&mut acc, &canon_gd.join(rel));
        }
    }
    hash_small_file_contents_into(&mut acc, &canon_common.join("info/exclude"), 65_536);
    if let Some(ref wt) = discovered_wt {
        hash_small_file_contents_into(&mut acc, &wt.join(".gitignore"), 65_536);
        hash_small_file_contents_into(&mut acc, &wt.join(".gitattributes"), 65_536);
        if wt_dep && !stamp_worktree_via_dircache(&mut acc, &idx_path, wt, needs_untracked_dirs) {
            return None;
        }
    } else if wt_dep {
        return None;
    }
    Some(fnv1a_128(&acc) as u64)
}

fn is_singleflight_env_key(b: &[u8]) -> bool {
    b.starts_with(b"GIT_")
        || b.starts_with(b"LC_")
        || matches!(
            b,
            b"HOME"
                | b"XDG_CONFIG_HOME"
                | b"LANG"
                | b"LANGUAGE"
                | b"COLUMNS"
                | b"PATH"
                | b"TZ"
                | b"NO_COLOR"
                | b"FORCE_COLOR"
                | b"CLICOLOR"
                | b"CLICOLOR_FORCE"
                | b"TERM"
                | b"COLORTERM"
                | b"PAGER"
                | b"LESS"
                | b"LV"
                | b"MORE"
                | b"USER"
                | b"LOGNAME"
                | b"TMPDIR"
                | b"TMP"
                | b"TEMP"
        )
}

fn push_framed_bytes(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s);
}

fn compute_singleflight_hash_and_stripe(git_bin: &Path, args: &[OsString]) -> (u128, u16) {
    let mut buf = Vec::with_capacity(512);
    push_framed_bytes(&mut buf, git_bin.as_os_str().as_encoded_bytes());
    if let Ok(cwd) = env::current_dir() {
        push_framed_bytes(&mut buf, cwd.as_os_str().as_encoded_bytes());
    } else {
        push_framed_bytes(&mut buf, b"");
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            static environ: *const *const libc::c_char;
        }
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(8);
        unsafe {
            let mut p = environ;
            if !p.is_null() {
                while !(*p).is_null() {
                    let raw = std::ffi::CStr::from_ptr(*p).to_bytes();
                    if let Some(eq) = raw.iter().position(|&c| c == b'=') {
                        let k = &raw[..eq];
                        if is_singleflight_env_key(k) {
                            pairs.push((k, &raw[eq + 1..]));
                        }
                    }
                    p = p.add(1);
                }
            }
        }
        pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
        buf.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
        for (k, v) in pairs {
            push_framed_bytes(&mut buf, k);
            push_framed_bytes(&mut buf, v);
        }
    }
    #[cfg(not(unix))]
    {
        let mut envs: Vec<(Vec<u8>, OsString)> = env::vars_os()
            .filter_map(|(k, v)| {
                let upper: Vec<u8> = k
                    .as_encoded_bytes()
                    .iter()
                    .map(u8::to_ascii_uppercase)
                    .collect();
                is_singleflight_env_key(&upper).then_some((upper, v))
            })
            .collect();
        envs.sort_by(|a, b| a.0.cmp(&b.0));
        buf.extend_from_slice(&(envs.len() as u32).to_le_bytes());
        for (k_up, v) in envs {
            push_framed_bytes(&mut buf, &k_up);
            push_framed_bytes(&mut buf, v.as_encoded_bytes());
        }
    }
    buf.extend_from_slice(&(args.len() as u32).to_le_bytes());
    for a in args {
        push_framed_bytes(&mut buf, a.as_encoded_bytes());
    }
    let h = fnv1a_128(&buf);
    let x = mix64((h as u64) ^ ((h >> 64) as u64));
    (h, (x & 0x03ff) as u16)
}

#[inline]
fn flight_secret(sf_dir: &Path) -> Option<[u8; 32]> {
    cache_secret_for_file(sf_dir)
}

fn flight_auth_tag(
    secret: &[u8; 32],
    key: &str,
    hdr: &[u8; 36],
    out_b: &[u8],
    err_b: &[u8],
) -> u64 {
    let key_tag = keyed_fast_hash64(secret, key.as_bytes());
    let out_tag = keyed_fast_hash64(secret, out_b);
    let err_tag = keyed_fast_hash64(secret, err_b);
    let mut msg = [0u8; 60];
    msg[0..36].copy_from_slice(hdr);
    msg[36..44].copy_from_slice(&key_tag.to_le_bytes());
    msg[44..52].copy_from_slice(&out_tag.to_le_bytes());
    msg[52..60].copy_from_slice(&err_tag.to_le_bytes());
    siphash24_keyed(secret, &msg)
}

struct BoundedByteQueue {
    inner: Mutex<(std::collections::VecDeque<Vec<u8>>, usize, bool, bool)>,
    cv: std::sync::Condvar,
    max_bytes: usize,
}

impl BoundedByteQueue {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new((std::collections::VecDeque::new(), 0, false, false)),
            cv: std::sync::Condvar::new(),
            max_bytes,
        }
    }

    fn push(&self, chunk: Vec<u8>) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        while !g.3 && g.1 > 0 && g.1 + chunk.len() > self.max_bytes {
            #[cfg(unix)]
            if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
                return false;
            }
            g = match self.cv.wait_timeout(g, Duration::from_millis(50)) {
                Ok((guard, _)) => guard,
                Err(_) => return false,
            };
        }
        #[cfg(unix)]
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            return false;
        }
        if g.3 {
            return false;
        }
        g.1 += chunk.len();
        g.0.push_back(chunk);
        self.cv.notify_all();
        true
    }

    fn finish_producer(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.2 = true;
            self.cv.notify_all();
        }
    }

    fn pop(&self) -> Option<Vec<u8>> {
        let mut g = self.inner.lock().ok()?;
        loop {
            if let Some(chunk) = g.0.pop_front() {
                g.1 = g.1.saturating_sub(chunk.len());
                self.cv.notify_all();
                return Some(chunk);
            }
            if g.2 || g.3 {
                return None;
            }
            g = self.cv.wait(g).ok()?;
        }
    }

    fn mark_reader_closed(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.0.clear();
            g.1 = 0;
            g.3 = true;
            self.cv.notify_all();
        }
    }
    fn is_reader_closed(&self) -> bool {
        self.inner.lock().map(|g| g.3).unwrap_or(true)
    }
}

/// Drains `src` at wire speed into `saved` (up to `cap`) while streaming to an independent
/// byte-bounded writer (`<= 8.25 MiB`), so a paused leader consumer never holds `{key}.lock`
/// while `git diff | head` still receives its first bytes immediately without orphaning `git`
/// or starving waiting followers of `.flight`!
#[cfg(unix)]
fn drain_and_forward<R: Read + std::os::fd::AsRawFd>(
    mut src: R,
    q: &BoundedByteQueue,
    cap: usize,
    slot: &Mutex<Option<File>>,
) -> (Vec<u8>, bool) {
    let fd = src.as_raw_fd();
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    let mut saved = Vec::new();
    let mut unshareable = false;
    let mut chunk = [0u8; 32_768];
    loop {
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            unshareable = true;
            saved = Vec::new();
            break;
        }
        let n = match src.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                unsafe {
                    let _ = libc::poll(&mut pfd, 1, 50);
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0
                    && (pfd.revents & libc::POLLIN) == 0
                {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        if !unshareable {
            if saved.len() + n <= cap {
                saved.extend_from_slice(&chunk[..n]);
            } else {
                unshareable = true;
                saved = Vec::new();
                drop(slot.lock().map(|mut s| s.take()));
            }
        }
        if !q.is_reader_closed() && !q.push(chunk[..n].to_vec()) && unshareable {
            break;
        }
        if q.is_reader_closed() && unshareable {
            break;
        }
    }
    q.finish_producer();
    (saved, unshareable)
}

#[cfg(not(unix))]
fn drain_and_forward(
    mut src: impl Read,
    q: &BoundedByteQueue,
    cap: usize,
    slot: &Mutex<Option<File>>,
) -> (Vec<u8>, bool) {
    let mut saved = Vec::new();
    let mut unshareable = false;
    let mut chunk = [0u8; 32_768];
    loop {
        let n = match src.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if !unshareable {
            if saved.len() + n <= cap {
                saved.extend_from_slice(&chunk[..n]);
            } else {
                unshareable = true;
                saved = Vec::new();
                drop(slot.lock().map(|mut s| s.take()));
            }
        }
        if !q.is_reader_closed() && !q.push(chunk[..n].to_vec()) && unshareable {
            break;
        }
        if q.is_reader_closed() && unshareable {
            break;
        }
    }
    q.finish_producer();
    (saved, unshareable)
}

fn forward_from_queue(
    q: &BoundedByteQueue,
    mut sink: impl Write,
    #[cfg(unix)] raw_fd: libc::c_int,
    epipe_flag: Option<&AtomicBool>,
) {
    while let Some(c) = q.pop() {
        #[cfg(unix)]
        let res = write_all_patient(&mut sink, &c, raw_fd);
        #[cfg(not(unix))]
        let res = sink.write_all(&c);
        if let Err(e) = res {
            if e.kind() == std::io::ErrorKind::BrokenPipe
                && let Some(fl) = epipe_flag
            {
                fl.store(true, AtomicOrdering::Release);
            }
            q.mark_reader_closed();
            return;
        }
    }
    #[cfg(unix)]
    let flush_res = flush_patient(&mut sink, raw_fd);
    #[cfg(not(unix))]
    let flush_res = sink.flush();
    if let Err(e) = flush_res
        && e.kind() == std::io::ErrorKind::BrokenPipe
        && let Some(fl) = epipe_flag
    {
        fl.store(true, AtomicOrdering::Release);
    }
}

fn execute_singleflight_leader(
    git_bin: &Path,
    args: &[OsString],
    sf_dir: &Path,
    data_path: &Path,
    key: &str,
    pre_stamp: u64,
    guard: File,
) -> i32 {
    // Keep `SIGPIPE` ignored (`SIG_IGN`) in `zgit` itself so a leader whose downstream pipe closes
    // early (`git diff | head -n 1`) never dies mid-flight leaving an orphaned `git` child or
    // starving waiting followers; if stdout saw `BrokenPipe`, re-raise `SIGPIPE` AFTER reaping `child`!
    #[cfg(unix)]
    let own_pgrp = !has_any_tty();
    #[cfg(not(unix))]
    let own_pgrp = true;
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_child_pre_exec(&mut cmd, own_pgrp, false);
    let started_mono = monotonic_nanos();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            drop(guard);
            direct_exec_git(git_bin, args, None);
        }
    };
    #[cfg(unix)]
    let child_pid = child.id() as libc::pid_t;
    #[cfg(unix)]
    if own_pgrp {
        ACTIVE_LEADER_PGID.store(child_pid, AtomicOrdering::Release);
    }
    let slot = Mutex::new(Some(guard));
    let out_q = BoundedByteQueue::new(MAX_FLIGHT_BYTES + 262_144);
    let err_q = BoundedByteQueue::new(MAX_FLIGHT_STDERR + 65_536);
    let stdout_epipe = AtomicBool::new(false);
    let (so, se) = (child.stdout.take(), child.stderr.take());

    let outcome = std::thread::scope(|s| {
        let oq_ref = &out_q;
        let eq_ref = &err_q;
        let slot_ref = &slot;
        let epipe_ref = &stdout_epipe;
        let abort_spawn = |ch: &mut std::process::Child| {
            oq_ref.mark_reader_closed();
            eq_ref.mark_reader_closed();
            oq_ref.finish_producer();
            eq_ref.finish_producer();
            drop(slot_ref.lock().map(|mut g| g.take()));
            let _ = ch.kill();
            let _ = ch.wait();
            #[cfg(unix)]
            ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
        };
        let h_out_fwd = std::thread::Builder::new().spawn_scoped(s, move || {
            forward_from_queue(
                oq_ref,
                std::io::stdout(),
                #[cfg(unix)]
                libc::STDOUT_FILENO,
                Some(epipe_ref),
            );
        });
        if h_out_fwd.is_err() {
            abort_spawn(&mut child);
            return None;
        }
        let h_err_fwd = std::thread::Builder::new().spawn_scoped(s, move || {
            forward_from_queue(
                eq_ref,
                std::io::stderr(),
                #[cfg(unix)]
                libc::STDERR_FILENO,
                None,
            );
        });
        if h_err_fwd.is_err() {
            abort_spawn(&mut child);
            return None;
        }
        let h_err = std::thread::Builder::new().spawn_scoped(s, move || match se {
            Some(e) => drain_and_forward(e, eq_ref, MAX_FLIGHT_STDERR, slot_ref),
            None => {
                eq_ref.finish_producer();
                (Vec::new(), false)
            }
        });
        if h_err.is_err() {
            abort_spawn(&mut child);
            return None;
        }
        let (out_b, out_exceeded) = match so {
            Some(o) => drain_and_forward(o, oq_ref, MAX_FLIGHT_BYTES, slot_ref),
            None => {
                oq_ref.finish_producer();
                (Vec::new(), false)
            }
        };
        let (err_b, err_exceeded) = match h_err {
            Ok(j) => j.join().unwrap_or_default(),
            Err(_) => {
                eq_ref.finish_producer();
                (Vec::new(), false)
            }
        };
        #[cfg(unix)]
        {
            let fwd_sig = take_forwarded_signal();
            if fwd_sig != 0 {
                let _ = terminate_with_signal_grace(
                    &mut child,
                    child_pid,
                    fwd_sig,
                    own_pgrp,
                    128 + fwd_sig,
                );
                ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
                drop(slot_ref.lock().map(|mut g| g.take()));
                return Some((Err(std::io::Error::other("signaled")), fwd_sig));
            }
        }
        let status = child.wait();
        #[cfg(unix)]
        ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
        #[cfg(unix)]
        let post_sig = take_forwarded_signal();
        #[cfg(not(unix))]
        let post_sig = 0i32;
        if post_sig != 0 {
            drop(slot_ref.lock().map(|mut g| g.take()));
            return Some((status, post_sig));
        }
        let completed_mono = monotonic_nanos();
        if (completed_mono & 0x1f00) == 0 || out_b.len() >= 262_144 {
            prune_stale_flights(sf_dir);
        }

        if let Ok(ref st) = status
            && let Some(code) = st.code()
            && !out_exceeded
            && !err_exceeded
            && out_b.len() + err_b.len() <= MAX_FLIGHT_BYTES
            && quick_repo_state_stamp(args) == Some(pre_stamp)
            && let Some(secret) = flight_secret(sf_dir)
        {
            let mut hdr = [0u8; 36];
            hdr[0..8].copy_from_slice(b"ZGITFLT8");
            hdr[8..16].copy_from_slice(&started_mono.to_le_bytes());
            hdr[16..24].copy_from_slice(&completed_mono.to_le_bytes());
            hdr[24..28].copy_from_slice(&code.to_le_bytes());
            hdr[28..32].copy_from_slice(&(out_b.len() as u32).to_le_bytes());
            hdr[32..36].copy_from_slice(&(err_b.len() as u32).to_le_bytes());
            let tag = flight_auth_tag(&secret, key, &hdr, &out_b, &err_b);
            let mut payload = Vec::with_capacity(44 + out_b.len() + err_b.len());
            payload.extend_from_slice(&hdr);
            payload.extend_from_slice(&tag.to_le_bytes());
            payload.extend_from_slice(&out_b);
            payload.extend_from_slice(&err_b);
            let _ = atomic_write_private(data_path, "flight", &payload, false);
        }
        // Publish `.flight` and release `{key}.lock` BEFORE waiting for downstream stdout/stderr drain!
        drop(slot_ref.lock().map(|mut g| g.take()));
        Some((status, 0))
    });
    #[cfg(unix)]
    if let Some((_, sig)) = outcome
        && sig != 0
    {
        reraise_fatal_signal(sig);
    }
    #[cfg(unix)]
    if stdout_epipe.load(AtomicOrdering::Acquire) {
        reraise_fatal_signal(libc::SIGPIPE);
    }
    match outcome {
        Some((Ok(st), _)) => propagate_exit_status(st),
        Some((Err(_), _)) => 1,
        None => run_git_supervised(git_bin, args, None),
    }
}

fn read_linearizable_flight(
    sf_dir: &Path,
    data_path: &Path,
    key: &str,
    arrival_mono: u64,
) -> Option<(i32, Vec<u8>, usize)> {
    let mut file = open_private_ro(data_path)?;
    let mut hdr44 = [0u8; 44];
    file.read_exact(&mut hdr44).ok()?;
    if &hdr44[0..8] != b"ZGITFLT8" {
        return None;
    }
    let hdr: [u8; 36] = hdr44[0..36].try_into().ok()?;
    let started_mono = le_u64(&hdr, 8);
    let completed_mono = le_u64(&hdr, 16);
    let now = monotonic_nanos();
    // Strict Herlihy-Wing linearizability: `[started_mono, completed_mono]` must lie inside `[arrival_mono, now]`.
    if started_mono < arrival_mono || completed_mono < started_mono || completed_mono > now {
        return None;
    }
    let code = le_i32(&hdr, 24);
    let out_len = le_u32(&hdr, 28) as usize;
    let err_len = le_u32(&hdr, 32) as usize;
    let body_len = out_len.checked_add(err_len)?;
    if body_len > MAX_FLIGHT_BYTES {
        return None;
    }
    let stored_tag = le_u64(&hdr44, 36);
    let mut body = Vec::with_capacity(body_len);
    file.take((body_len + 1) as u64)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() != body_len {
        return None;
    }
    let secret = flight_secret(sf_dir)?;
    let out_s = &body[..out_len];
    let err_s = &body[out_len..];
    (flight_auth_tag(&secret, key, &hdr, out_s, err_s) == stored_tag)
        .then_some((code, body, out_len))
}

fn prune_stale_flights(dir: &Path) {
    const MAX_SF_DIR_BYTES: u64 = 64 * 1024 * 1024;
    let Ok(prune_lock) = open_private_rw(&dir.join(".prune.lock"), false) else {
        return;
    };
    if prune_lock.try_lock().is_err() {
        return;
    }
    let now = std::time::SystemTime::now();
    let cutoff = now
        .checked_sub(Duration::from_secs(30))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let young_guard = now
        .checked_sub(Duration::from_secs(5))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut kept_flights: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    let mut total_bytes: u64 = 0;
    for ent in rd.flatten() {
        let nb = ent.file_name();
        let b = nb.as_encoded_bytes();
        let is_tmp = contains_subslice(b, b".tmp.") || contains_subslice(b, b".retire.");
        let is_flight = b.ends_with(b".flight");
        if !is_tmp && !is_flight {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        if mtime < cutoff {
            let _ = fs::remove_file(ent.path());
        } else if is_flight {
            let len = meta.len();
            total_bytes = total_bytes.saturating_add(len);
            kept_flights.push((mtime, len, ent.path()));
        }
    }
    if total_bytes > MAX_SF_DIR_BYTES {
        kept_flights.sort_by_key(|(mt, _, _)| *mt);
        for (mt, len, p) in kept_flights {
            if total_bytes <= MAX_SF_DIR_BYTES {
                break;
            }
            // Protect active `< 5s` `.flight` files so waiting followers can read them before eviction.
            if mt >= young_guard {
                continue;
            }
            if fs::remove_file(&p).is_ok() {
                total_bytes = total_bytes.saturating_sub(len);
            }
        }
    }
    drop(prune_lock);
}

fn monotonic_nanos() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
        }
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}
