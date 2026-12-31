//! Parent-death orphan watcher (`pidfd` on Linux, `kqueue` on macOS) and abandoned-pipe progress monitor.

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(unix)]
use std::{
    env,
    sync::{Once, OnceLock, atomic::Ordering as AtomicOrdering},
    time::{Duration, Instant},
};

#[cfg(unix)]
use super::{
    ACTIVE_LEADER_PGID, ORPHAN_STAGE, ORPHAN_TICK, STDOUT_BYTES_WRITTEN,
    is_synchronous_headless_stream, kill_pgrp_with_grace,
};

#[cfg(unix)]
static ORPHAN_GUARD_ONCE: Once = Once::new();
#[cfg(unix)]
const DEFAULT_ORPHAN_STALL_SECS: u64 = 30;

#[cfg(unix)]
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ParentWatch {
    Watched(libc::c_int),
    PollPpid(libc::pid_t),
    AlreadyDead,
    Unsupported,
}

/// One watch on the original parent for the whole process. Re-opening later would watch whichever process
/// adopted us if the parent had died in between.
#[cfg(unix)]
pub(super) fn parent_watch() -> ParentWatch {
    static WATCH: OnceLock<ParentWatch> = OnceLock::new();
    *WATCH.get_or_init(open_parent_watch)
}

#[inline]
pub fn is_already_orphaned() -> bool {
    #[cfg(unix)]
    return parent_watch() == ParentWatch::AlreadyDead;
    #[cfg(not(unix))]
    false
}

/// Arms a zero-CPU kernel wait on the launching parent (`pidfd_open` / `kqueue`) so accelerated walks,
/// multi-core verifies, and singleflight leaders stop once the parent is gone AND the output is abandoned.
pub fn arm_process_orphan_guard() {
    #[cfg(unix)]
    if is_synchronous_headless_stream() {
        ORPHAN_GUARD_ONCE.call_once(|| {
            let parent = parent_watch();
            if parent != ParentWatch::Unsupported {
                let _ = std::thread::Builder::new()
                    .name("zgit-ppid".into())
                    .spawn(move || run_orphan_watcher(parent));
            }
        });
    }
}

#[cfg(unix)]
fn run_orphan_watcher(parent: ParentWatch) {
    let stage = || ORPHAN_STAGE.load(AtomicOrdering::Acquire);
    match parent {
        ParentWatch::Watched(fd) => {
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            while unsafe { libc::poll(&mut pfd, 1, -1) } <= 0 {
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    return;
                }
            }
        }
        ParentWatch::PollPpid(orig_ppid) => {
            while stage() == 0 && unsafe { libc::getppid() } == orig_ppid {
                std::thread::sleep(ORPHAN_TICK);
            }
        }
        ParentWatch::AlreadyDead => {}
        ParentWatch::Unsupported => return,
    }
    let mut output = OrphanOutput::new(std::process::id());
    while stage() == 0 {
        if output.is_abandoned() {
            if ORPHAN_STAGE
                .compare_exchange(0, 2, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
                .is_ok()
            {
                kill_pgrp_with_grace(ACTIVE_LEADER_PGID.load(AtomicOrdering::Acquire));
                crate::stats::record_orphan_reap();
                std::process::exit(143);
            }
            return;
        }
        std::thread::sleep(ORPHAN_TICK);
    }
}

/// Decides whether an orphan's stdout is still wanted. A dead parent alone proves nothing (another process
/// may be reading the pipe); a closed read end, or no output movement for the stall limit, does.
#[cfg(unix)]
pub(super) struct OrphanOutput {
    writer_pid: u32,
    stall_limit: Duration,
    closed_only: bool,
    last: Option<(bool, libc::c_int, u64, u64)>,
    moved_at: Instant,
}

#[cfg(unix)]
impl OrphanOutput {
    pub(super) fn new(writer_pid: u32) -> Self {
        let env_s = env::var("ZGIT_ORPHAN_STALL_SECS").ok().and_then(|v| v.trim().parse().ok());
        let secs = env_s.filter(|&s| s > 0).unwrap_or(DEFAULT_ORPHAN_STALL_SECS);
        Self {
            writer_pid,
            stall_limit: Duration::from_secs(secs),
            closed_only: parent_watch() == ParentWatch::AlreadyDead,
            last: None,
            moved_at: Instant::now(),
        }
    }

    fn check_stalled(&mut self, state: (bool, libc::c_int, u64, u64)) -> bool {
        if self.last != Some(state) {
            self.last = Some(state);
            self.moved_at = Instant::now();
        }
        self.moved_at.elapsed() >= self.stall_limit
    }

    pub(super) fn is_abandoned(&mut self) -> bool {
        let mut pfd = libc::pollfd { fd: libc::STDOUT_FILENO, events: libc::POLLOUT, revents: 0 };
        let mut queued: libc::c_int = 0;
        unsafe {
            libc::poll(&mut pfd, 1, 0);
            libc::ioctl(libc::STDOUT_FILENO, libc::FIONREAD, &mut queued);
        }
        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return true;
        }
        let writable = pfd.revents & libc::POLLOUT != 0;
        let pgid = ACTIVE_LEADER_PGID.load(AtomicOrdering::Acquire);
        let epid = if self.writer_pid == std::process::id() && pgid > 1 {
            pgid as u32
        } else {
            self.writer_pid
        };
        if self.closed_only {
            // Already reparented to PID 1 / `systemd --user`: keep quiet readers (`writable`) alive,
            // reaping only if stdout's pipe stays full (`!writable`) with zero progress for `stall_limit`.
            if writable {
                self.moved_at = Instant::now();
                return false;
            }
            let (a, w) = proc_pipe_full_progress(epid);
            return self.check_stalled((false, queued, a, w));
        }
        let busy =
            has_running_helper(epid) || !proc_activity_observable(epid) || proc_in_disk_sleep(epid);
        if writable && busy {
            self.moved_at = Instant::now();
            return false;
        }
        // Count CPU ticks + write I/O when `writable` so CPU-bound `log -S` stays alive while idle orphans reap.
        let (act, wake) =
            if writable { (proc_cpu_and_io(epid), 0) } else { proc_pipe_full_progress(epid) };
        self.check_stalled((writable, queued, act, wake))
    }
}

#[cfg(target_os = "linux")]
fn linux_child_pids(pid: u32) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(format!("/proc/{pid}/task")) else { return Vec::new() };
    let mut out = Vec::new();
    for txt in rd.flatten().filter_map(|e| fs::read_to_string(e.path().join("children")).ok()) {
        for cpid in txt.split_whitespace().filter_map(|t| t.parse::<u32>().ok()).filter(|&c| c > 0)
        {
            if !out.contains(&cpid) {
                out.push(cpid);
            }
        }
    }
    out
}

/// True while the supervised git (or `zgit` itself during `stream_render`) has live helper/worker children.
#[cfg(target_os = "linux")]
pub(super) fn has_running_helper(pid: u32) -> bool {
    !linux_child_pids(pid).is_empty()
}

#[cfg(target_os = "macos")]
fn macos_child_pids(pid: u32) -> Vec<u32> {
    unsafe extern "C" {
        fn proc_listchildpids(ppid: i32, buf: *mut libc::c_void, sz: i32) -> i32;
    }
    let mut pids: [libc::pid_t; 64] = [0; 64];
    let sz = std::mem::size_of_val(&pids) as i32;
    let n = unsafe { proc_listchildpids(pid as i32, pids.as_mut_ptr().cast(), sz) };
    if n <= 0 {
        Vec::new()
    } else {
        pids.into_iter().filter(|&p| p > 0).map(|p| p as u32).collect()
    }
}

#[cfg(target_os = "macos")]
pub(super) fn has_running_helper(pid: u32) -> bool {
    !macos_child_pids(pid).is_empty()
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(super) fn has_running_helper(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn proc_counter(pid: u32, file: &str, key: &str) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/{file}"))
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix(key)?.trim().parse().ok()))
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
pub(super) fn proc_in_disk_sleep(pid: u32) -> bool {
    let check_one = |p: u32| {
        fs::read(format!("/proc/{p}/stat"))
            .ok()
            .and_then(|s| s.get(s.iter().rposition(|&b| b == b')')? + 2).copied())
            .is_some_and(|st| st == b'D')
    };
    check_one(pid)
        || (pid == std::process::id() && linux_child_pids(pid).into_iter().any(check_one))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(super) fn proc_in_disk_sleep(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn proc_single_cpu_ticks(pid: u32) -> u64 {
    fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            let after = s.get(s.iter().rposition(|&b| b == b')')? + 2..)?;
            let mut it = after.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty());
            let u: u64 = std::str::from_utf8(it.nth(11)?).ok()?.parse().ok()?;
            let k: u64 = std::str::from_utf8(it.next()?).ok()?.parse().ok()?;
            Some(u.wrapping_add(k))
        })
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub(super) fn proc_cpu_and_io(pid: u32) -> u64 {
    let rch = if pid == std::process::id() { 0 } else { proc_counter(pid, "io", "rchar:") };
    let mut total = proc_single_cpu_ticks(pid)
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
    (written, proc_counter(pid, "status", "voluntary_ctxt_switches:"))
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Default)]
struct MacProcTaskInfo {
    _sz: [u64; 2],
    pti_total_user: u64,
    pti_total_system: u64,
    _thr: [u64; 2],
    _pf: [i32; 2],
    pti_pageins: i32,
    _cm: [i32; 4],
    pti_syscalls_unix: i32,
    pti_csw: i32,
    _tail: [i32; 3],
}

#[cfg(target_os = "macos")]
fn macos_task_info(pid: u32) -> Option<MacProcTaskInfo> {
    unsafe extern "C" {
        fn proc_pidinfo(pid: i32, flv: i32, arg: u64, buf: *mut libc::c_void, sz: i32) -> i32;
    }
    let (mut ti, need) =
        (MacProcTaskInfo::default(), std::mem::size_of::<MacProcTaskInfo>() as i32);
    (unsafe { proc_pidinfo(pid as i32, 4, 0, std::ptr::from_mut(&mut ti).cast(), need) } >= need)
        .then_some(ti)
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
pub(super) fn proc_cpu_and_io(pid: u32) -> u64 {
    let Some(ti) = macos_task_info(pid) else { return 0 };
    if pid == std::process::id() {
        // Quantize self CPU into 25 ms buckets so `zgit-ppid`'s ~15 us/tick polling never moves
        // the activity counter while genuine in-process work advances it 40x/second.
        let cpu_ns = macos_mach_ticks_to_nanos(ti.pti_total_user.wrapping_add(ti.pti_total_system));
        let mut total = (cpu_ns / 25_000_000)
            .wrapping_add(STDOUT_BYTES_WRITTEN.load(AtomicOrdering::Relaxed))
            .wrapping_add(ti.pti_pageins as u32 as u64);
        for cti in macos_child_pids(pid).into_iter().filter_map(macos_task_info) {
            total = total
                .wrapping_add(cti.pti_total_user)
                .wrapping_add(cti.pti_total_system)
                .wrapping_add(cti.pti_syscalls_unix as u32 as u64);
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
    macos_task_info(pid)
        .map_or((0, 0), |ti| (ti.pti_syscalls_unix as u32 as u64, ti.pti_csw as u32 as u64))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(super) fn proc_cpu_and_io(_pid: u32) -> u64 {
    0
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn proc_pipe_full_progress(pid: u32) -> (u64, u64) {
    if pid == std::process::id() {
        return (STDOUT_BYTES_WRITTEN.load(AtomicOrdering::Relaxed), 0);
    }
    (0, 0)
}

#[cfg(target_os = "linux")]
fn is_adopted_by_reaper(ppid: libc::pid_t) -> bool {
    let me = std::process::id().to_string();
    if ppid <= 0 || !fs::read_link("/proc/self").is_ok_and(|p| p.to_str() == Some(me.as_str())) {
        // `ppid == 0` or an unmounted outer `/proc` (`unshare --pid` without `--mount-proc`)
        // means our live parent is in an ancestor or custom PID namespace.
        return false;
    }
    if ppid == 1 {
        const REAPERS: &str = "systemd init tini dumb-init docker-init catatonit s6-svscan runit";
        return fs::read_to_string("/proc/1/comm")
            .is_ok_and(|c| crate::plumbing::flag_in(c.trim().as_bytes(), REAPERS));
    }
    // Check world-readable `/proc/<ppid>/cmdline` (`/proc/<ppid>/exe` returns EACCES on non-dumpable
    // `systemd --user` under Fedora SELinux): require `argv[0]` to be `systemd` (`.../systemd`) AND
    // an exact `--user` argument so neither `prctl("systemd")` nor `python --user systemd-foo` matches.
    let Ok(cmd) = fs::read(format!("/proc/{ppid}/cmdline")) else { return false };
    let mut args = cmd.split(|&b| b == 0);
    args.next().is_some_and(|a0| a0 == b"systemd" || a0.ends_with(b"/systemd"))
        && args.any(|a| a == b"--user")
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
            let dead = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                || libc::getppid() != ppid;
            return if dead { ParentWatch::AlreadyDead } else { ParentWatch::PollPpid(ppid) };
        }
        let rfd = fd as libc::c_int;
        if libc::getppid() != ppid {
            libc::close(rfd);
            ParentWatch::AlreadyDead
        } else {
            ParentWatch::Watched(rfd)
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(super) fn open_kqueue_proc_exit(pid: libc::pid_t) -> Result<libc::c_int, bool> {
    unsafe {
        let kq = libc::kqueue();
        if kq < 0 {
            return Err(false);
        }
        let fl = libc::fcntl(kq, libc::F_GETFD);
        if fl >= 0 {
            let _ = libc::fcntl(kq, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
        let mut kev: libc::kevent = std::mem::zeroed();
        kev.ident = pid as libc::uintptr_t;
        kev.filter = libc::EVFILT_PROC;
        kev.flags = libc::EV_ADD | libc::EV_ONESHOT;
        kev.fflags = libc::NOTE_EXIT;
        if libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) < 0 {
            let esrch = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            libc::close(kq);
            Err(esrch)
        } else {
            Ok(kq)
        }
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn open_parent_watch() -> ParentWatch {
    unsafe {
        let ppid = libc::getppid();
        if ppid <= 1 {
            return ParentWatch::AlreadyDead;
        }
        match open_kqueue_proc_exit(ppid) {
            Ok(kq) if libc::getppid() != ppid => {
                libc::close(kq);
                ParentWatch::AlreadyDead
            }
            Ok(kq) => ParentWatch::Watched(kq),
            Err(esrch) if esrch || libc::getppid() != ppid => ParentWatch::AlreadyDead,
            Err(_) => ParentWatch::PollPpid(ppid),
        }
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
fn open_parent_watch() -> ParentWatch {
    let ppid = unsafe { libc::getppid() };
    if ppid <= 1 { ParentWatch::AlreadyDead } else { ParentWatch::PollPpid(ppid) }
}
