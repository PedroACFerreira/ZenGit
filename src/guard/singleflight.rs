//! Linearizable (`ZGITFLT8`) diff, status, `ls-files` & `grep` singleflight coalescer. Callers share
//! runs that started after they arrived; older runs need an unchanged full repo stamp.

use std::{
    cell::OnceCell,
    collections::{HashSet, VecDeque},
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read},
    iter::Peekable,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use crate::plumbing::any_git_trace_enabled;
use crate::{
    auth::{cache_secret_for_file, fast_hash64, fnv1a_128, keyed_fast_hash64, siphash24_keyed},
    cli::ConfigFacts,
    index::{RepoContext, push_system_config_paths, refs_is_valid_git_ref_name},
    odb::{EMPTY_TREE_OID, GitOdb, Oid20, parse_hex_oid},
    plumbing::{flag_in, has_any_prefix},
    sys::{
        LockTry, atomic_write_private, cache_root_dir, contains_subslice, create_private_dir_all,
        le_i32, le_u32, le_u64, open_nonblocking_ro, open_private_ro, open_private_rw,
        read_bounded_regular_file, read_exact_at_file, try_lock_bounded, try_lock_exclusive_status,
        try_lock_shared_status, write_all_at_file,
    },
};
#[cfg(not(unix))]
use std::io::Write as _;

use super::{
    arm_process_orphan_guard, configure_child_pre_exec, direct_exec_git, is_already_orphaned,
    propagate_exit_status, reset_sigpipe_default, run_git_supervised, scrub_internal_zgit_env,
    stdout_and_stderr_share_target,
};

#[cfg(unix)]
use super::{
    ACTIVE_LEADER_PGID, FORWARDED_SIGNAL, flush_patient, has_any_tty, has_stdio_tty,
    install_supervisor_signal_handlers, reraise_fatal_signal, restore_supervisor_signal_handlers,
    set_raw_fd_nonblock, should_restore_tty_sigs, signal_is_ignored, stdout_is_pipe_or_socket,
    take_forwarded_signal, term_grace, write_all_patient,
};

const MAX_FLIGHT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERR: usize = 256 * 1024;
const MAX_CONFIG: usize = 262_144;
const MAX_ATTRS: usize = 65_536;

/// How long an unchanged-repo flight may serve callers that arrived after it started.
const SEQ_REUSE_NANOS: u64 = 5_000_000_000;
/// Cooldown during which a structurally over-budget repo skips re-walking the worktree on solo calls.
const UNSUPPORTED_STAMP_COOLDOWN_MS: u64 = 30_000;
/// Top-16-bit tag in `opt_stamp` marking an active cooldown; the low 48 bits hold the monotonic
/// millisecond deadline (`2^48 ms ~= 8,925 years`). Real hashes with this prefix (or `<= 1`) flip bit 63.
const STAMP_COOLDOWN_TAG: u64 = 0x0001_0000_0000_0000;
const STAMP_COOLDOWN_MASK: u64 = 0xFFFF_0000_0000_0000;
const STAMP_COOLDOWN_MS_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
/// Last-run duration (`40 ms`) above which stamping upgrades from fast-tier to slow-tier caps.
const SLOW_TIER_THRESHOLD_NANOS: u64 = 40_000_000;

fn normalize_valid_stamp(h: u64) -> u64 {
    if h <= 1 || (h & STAMP_COOLDOWN_MASK) == STAMP_COOLDOWN_TAG { h ^ (1u64 << 63) } else { h }
}

fn encode_cooldown_stamp(until_ms: u64) -> u64 {
    STAMP_COOLDOWN_TAG | (until_ms & STAMP_COOLDOWN_MS_MASK)
}

fn decode_cooldown_until_ms(opt_stamp: u64) -> Option<u64> {
    ((opt_stamp & STAMP_COOLDOWN_MASK) == STAMP_COOLDOWN_TAG)
        .then_some(opt_stamp & STAMP_COOLDOWN_MS_MASK)
}

fn is_valid_stamp(opt_stamp: u64) -> bool {
    opt_stamp >= 2 && (opt_stamp & STAMP_COOLDOWN_MASK) != STAMP_COOLDOWN_TAG
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StampOutcome {
    Valid(u64),
    Unsettled,
    Unsupported,
}

#[derive(Clone, Copy)]
struct TimedStamp {
    outcome: StampOutcome,
    elapsed_ns: u64,
    last_run_ns: u64,
    cooldown_until_ms: Option<u64>,
}
/// How long a follower waits for the running leader before running `git` itself.
const FOLLOWER_WAIT: Duration = Duration::from_secs(60);
/// Fast-tier wall-clock cap on stamping the worktree. Past it, running `git` again is cheaper.
const WORKTREE_STAMP_BUDGET: Duration = Duration::from_millis(4);
/// `magic | started | completed | exit code | out len | err len | opt_stamp`, followed by the auth tag.
const HDR_LEN: usize = 44;

type FlightCtx<'a> = (&'a Path, &'a Path, &'a str, &'a RepoStampInputs);
type SlotGuard = Mutex<Option<File>>;

fn scan_sf_globals(args: &[OsString], mut cwd: Option<&mut PathBuf>, no_gd: bool) -> Option<usize> {
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" || b == b"--" {
            break;
        }
        if b == b"-C" {
            if let Some(ref mut base) = cwd
                && let Some(d) = args.get(i + 1).filter(|d| !d.is_empty())
            {
                let p = Path::new(d);
                **base = if p.is_absolute() { p.to_path_buf() } else { base.join(p) };
            }
            i += 2;
        } else if b.starts_with(b"-C") && b.len() > 2 {
            if let Some(ref mut base) = cwd {
                let sub = crate::sys::path_from_os_bytes(&b[2..])?;
                **base = if sub.is_absolute() { sub } else { base.join(sub) };
            }
            i += 1;
        } else if no_gd
            && (matches!(b, b"--git-dir" | b"--work-tree")
                || has_any_prefix(b, "--git-dir= --work-tree="))
        {
            return None;
        } else {
            i +=
                if flag_in(b, "-c --git-dir --work-tree --namespace --config-env") { 2 } else { 1 };
        }
    }
    Some(i)
}

#[cfg(unix)]
fn has_special_fifo_or_device_arg(args: &[OsString]) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    let mut eff_cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let Some(i) = scan_sf_globals(args, Some(&mut eff_cwd), false) else { return true };
    let check_path = |cand: &Path| {
        let p = if cand.is_absolute() { cand.to_path_buf() } else { eff_cwd.join(cand) };
        fs::metadata(&p).is_ok_and(|m| {
            let ft = m.file_type();
            ft.is_fifo() || ft.is_char_device() || ft.is_socket()
        })
    };
    args.get(i + 1..).unwrap_or(&[]).iter().any(|a| {
        let b = a.as_encoded_bytes();
        if b.is_empty() {
            return false;
        }
        if !b.starts_with(b"-") {
            return check_path(Path::new(a));
        }
        b.iter()
            .position(|&c| c == b'=')
            .map(|eq| &b[eq + 1..])
            .or_else(|| (b.len() > 2 && matches!(b[1], b'O' | b'f')).then(|| &b[2..]))
            .is_some_and(|rhs| {
                check_path(Path::new(unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(rhs) }))
            })
    })
}

#[cfg(not(unix))]
fn has_special_fifo_or_device_arg(_args: &[OsString]) -> bool {
    false
}

fn write_io_chunk(bytes: &[u8], is_err: bool) -> io::Result<()> {
    #[cfg(unix)]
    return if is_err {
        write_all_patient(&mut io::stderr(), bytes, libc::STDERR_FILENO)
    } else {
        write_all_patient(&mut io::stdout(), bytes, libc::STDOUT_FILENO)
    };
    #[cfg(not(unix))]
    if is_err { io::stderr().write_all(bytes) } else { io::stdout().write_all(bytes) }
}

fn flush_io_stream(is_err: bool) -> io::Result<()> {
    #[cfg(unix)]
    return if is_err {
        flush_patient(&mut io::stderr(), libc::STDERR_FILENO)
    } else {
        flush_patient(&mut io::stdout(), libc::STDOUT_FILENO)
    };
    #[cfg(not(unix))]
    if is_err { io::stderr().flush() } else { io::stdout().flush() }
}

fn write_stream_patient(bytes: &[u8], is_err: bool) -> io::Result<()> {
    if !bytes.is_empty() {
        write_io_chunk(bytes, is_err)?;
        flush_io_stream(is_err)?;
    }
    Ok(())
}

fn replay_flight_output(code: i32, out_b: &[u8], err_b: &[u8]) -> i32 {
    crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_FOLLOWER);
    reset_sigpipe_default();
    let out_res = if !err_b.is_empty() && !out_b.is_empty() && err_b.len() > 4096 {
        // Drain stderr concurrently when > 4 KiB so stdout-first readers never deadlock on a full pipe.
        std::thread::scope(|s| {
            let eh = std::thread::Builder::new()
                .spawn_scoped(s, || write_stream_patient(err_b, true))
                .ok();
            if eh.is_none() {
                let _ = write_stream_patient(err_b, true);
            }
            let or = write_stream_patient(out_b, false);
            if let Some(h) = eh {
                let _ = h.join();
            }
            or
        })
    } else {
        let _ = write_stream_patient(err_b, true);
        write_stream_patient(out_b, false)
    };
    if out_res.is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe) { 141 } else { code }
}

fn is_pipe_singleflight_eligible(args: &[OsString]) -> bool {
    #[cfg(unix)]
    {
        // The stall watchdog lives in `run_watched`, so an explicit limit opts out of sharing.
        let tty_ok = env::var_os("ZGIT_NO_GUARD").is_none()
            && env::var_os("ZGIT_PIPE_STALL_SECS").is_none()
            && !has_stdio_tty()
            && stdout_is_pipe_or_socket();
        let sig_ok = !signal_is_ignored(libc::SIGINT) && !signal_is_ignored(libc::SIGHUP);
        let env_ok = env::current_dir().is_ok()
            && env::var_os("GIT_EXTERNAL_DIFF").is_none()
            && !any_git_trace_enabled();
        let global_end = scan_sf_globals(args, None, false).unwrap_or(args.len());
        let paged = args[..global_end]
            .iter()
            .map(|a| a.as_encoded_bytes())
            .any(|b| matches!(b, b"-p" | b"--paginate"));
        tty_ok && sig_ok && env_ok && !paged
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        false
    }
}

pub fn run_empty_tree_diff_singleflight(git_bin: &Path, args: &[OsString]) -> i32 {
    let arrival = monotonic_nanos();
    let fallback_supervised = || -> i32 {
        if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
            crate::tools::report_executed_route("guarded-passthrough");
        }
        run_git_supervised(git_bin, args, None)
    };
    if is_already_orphaned() || !is_pipe_singleflight_eligible(args) {
        return fallback_supervised();
    }
    let Some(sf_dir) = cache_root_dir().map(|d| d.join("singleflight")) else {
        return fallback_supervised();
    };

    if stdout_and_stderr_share_target() || has_special_fifo_or_device_arg(args) {
        return fallback_supervised();
    }
    let Some((scope, inputs)) = repo_scope_hash(git_bin, args) else {
        return fallback_supervised();
    };
    let key_hash = compute_singleflight_hash(git_bin, args);
    let mut key_bytes = [0u8; 24];
    key_bytes[..16].copy_from_slice(&key_hash.to_le_bytes());
    key_bytes[16..].copy_from_slice(&scope.to_le_bytes());
    let key = format!("{:032x}", fnv1a_128(&key_bytes));
    let data_path = sf_dir.join(format!("{key}.flight"));
    let ctx: FlightCtx<'_> = (&sf_dir, &data_path, &key, &inputs);

    // Taken at most once per wait, always after `arrival`, so it can both justify replaying an older
    // flight and serve as the leader's pre-run stamp.
    let mut stamp: OnceCell<TimedStamp> = OnceCell::new();
    // Waiting keeps the default signal actions, so `Ctrl-C` ends a follower at once (it owns no child).
    arm_process_orphan_guard();
    if let Some((code, body, out_len)) = read_flight(ctx, arrival, &stamp) {
        return replay_flight_output(code, &body[..out_len], &body[out_len..]);
    }

    // 12-bit batch stripe with two lanes (at most 8,192 bounded lockfiles, zero unlinks).
    let b_stripe = (((key_hash >> 64) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 52) as u16;
    let open_lane = |suffix: &str| {
        let lock_path = sf_dir.join(format!("batch_{b_stripe:03x}{suffix}.lock"));
        open_private_rw(&lock_path, false).or_else(|e| {
            (e.kind() == io::ErrorKind::NotFound).then_some(()).ok_or(e)?;
            create_private_dir_all(&sf_dir)?;
            open_private_rw(&lock_path, false)
        })
    };
    let Ok(mut lock_file) = open_lane("") else { return fallback_supervised() };
    let mut second_lane = false;
    let deadline = Instant::now() + FOLLOWER_WAIT;
    loop {
        match try_lock_exclusive_status(&lock_file) {
            LockTry::Acquired => {
                // Before anything slow: callers arriving while we stamp must see a run about to start,
                // not the previous run's start time.
                note_run_start(&lock_file, 0);
                // The previous leader may have published between our last look and this lock.
                if let Some((code, body, out_len)) = read_flight(ctx, arrival, &stamp) {
                    drop(lock_file);
                    return replay_flight_output(code, &body[..out_len], &body[out_len..]);
                }
                let pre_stamp = *stamp.get_or_init(|| {
                    compute_full_state_stamp_timed(&inputs, last_flight_run_ns(&data_path))
                });
                // Without a stamp only callers that arrive before `started_mono` can share this run. The
                // second lane means a burst is under way, so give siblings a quarter of the last run
                // (1.5 to 8 ms) to arrive. A first-lane caller may be alone, so it never waits.
                if second_lane && !matches!(pre_stamp.outcome, StampOutcome::Valid(_)) {
                    let last_run = last_flight_run_ns(&data_path);
                    let window = (last_run / 4).clamp(1_500_000, 8_000_000);
                    std::thread::sleep(Duration::from_nanos(window));
                }
                if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
                    crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_LEADER);
                }
                #[cfg(unix)]
                let _ = install_supervisor_signal_handlers(!has_any_tty());
                return execute_leader(git_bin, args, (ctx, pre_stamp), lock_file);
            }
            LockTry::Unsupported => return fallback_supervised(),
            // Without a stamp we cannot share a run that started before we arrived, and waiting for it
            // only to run `git` afterwards would double our latency. Lead or join the next batch.
            LockTry::Contended if !second_lane => {
                if !matches!(
                    stamp
                        .get_or_init(|| {
                            compute_full_state_stamp_timed(&inputs, last_flight_run_ns(&data_path))
                        })
                        .outcome,
                    StampOutcome::Valid(_)
                ) && read_run_start(&lock_file).is_some_and(|t| t != 0 && t < arrival)
                {
                    let Ok(next) = open_lane("_b") else { return fallback_supervised() };
                    (lock_file, second_lane) = (next, true);
                    continue;
                }
            }
            LockTry::Contended => {}
        }

        // Fast 400us cap for the first ~13ms so short bursts wake promptly, then 8ms up to `deadline`.
        let (mut backoff_us, mut polls) = (100u64, 0u32);
        loop {
            match try_lock_shared_status(&lock_file) {
                LockTry::Acquired => break,
                LockTry::Unsupported => return fallback_supervised(),
                LockTry::Contended => {}
            }
            if Instant::now() >= deadline {
                return fallback_supervised();
            }
            std::thread::sleep(Duration::from_micros(backoff_us));
            polls += 1;
            backoff_us = (backoff_us * 2).min(if polls < 32 { 400 } else { 8_000 });
        }
        let _ = lock_file.unlock();
        stamp = OnceCell::new();
        if let Some((code, body, out_len)) = read_flight(ctx, arrival, &stamp) {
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
            return (fnv1a_128(&b) as u64) | 1;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            let sysctl = |name: &std::ffi::CStr, out: *mut libc::c_void, len: &mut usize| {
                libc::sysctlbyname(name.as_ptr(), out, len, std::ptr::null_mut(), 0) == 0
            };
            let (mut buf, mut len) = ([0u8; 64], 64usize);
            if sysctl(c"kern.bootsessionuuid", buf.as_mut_ptr().cast(), &mut len) && len > 0 {
                return (fnv1a_128(&buf[..len.min(64)]) as u64) | 1;
            }
            let (mut tv, mut tv_len) =
                (std::mem::zeroed::<libc::timeval>(), size_of::<libc::timeval>());
            if sysctl(c"kern.boottime", std::ptr::from_mut(&mut tv).cast(), &mut tv_len) {
                let mut raw = [0u8; 16];
                raw[..8].copy_from_slice(&tv.tv_sec.to_le_bytes());
                raw[8..].copy_from_slice(&i64::from(tv.tv_usec).to_le_bytes());
                return (fnv1a_128(&raw) as u64) | 1;
            }
        }
        #[cfg(target_os = "netbsd")]
        unsafe {
            let mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
            let (mut ts, mut len) =
                (std::mem::zeroed::<libc::timespec>(), size_of::<libc::timespec>());
            let out = std::ptr::from_mut(&mut ts).cast();
            if libc::sysctl(mib.as_ptr(), 2, out, &mut len, std::ptr::null_mut(), 0) == 0 {
                return (fnv1a_128(format!("{}.{}", ts.tv_sec, ts.tv_nsec).as_bytes()) as u64) | 1;
            }
        }
        #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "dragonfly"))]
        unsafe {
            let mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
            let (mut tv, mut len) =
                (std::mem::zeroed::<libc::timeval>(), size_of::<libc::timeval>());
            let out = std::ptr::from_mut(&mut tv).cast();
            if libc::sysctl(mib.as_ptr(), 2, out, &mut len, std::ptr::null_mut(), 0) == 0 {
                // The field widths differ between the BSDs, so hash their decimal form.
                return (fnv1a_128(format!("{}.{}", tv.tv_sec, tv.tv_usec).as_bytes()) as u64) | 1;
            }
        }
        // Fallback for `/proc`-less containers and Unixes without a boot-time sysctl (e.g.
        // illumos/Solaris): 4-second bucket of `(realtime - monotonic)`. A reboot resets
        // `CLOCK_MONOTONIC` near 0, shifting the bucket forward by the entire prior uptime.
        #[cfg(unix)]
        if let Ok(rt) = std::time::UNIX_EPOCH.elapsed() {
            let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 && ts.tv_sec >= 0
            {
                let bucket = rt.as_secs().saturating_sub(ts.tv_sec as u64) >> 2;
                if bucket > 0 {
                    return bucket | 1;
                }
            }
        }
        0
    })
}

#[cfg(unix)]
fn same_filesystem(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!((fs::metadata(a), fs::metadata(b)), (Ok(ma), Ok(mb)) if ma.dev() == mb.dev())
}

#[cfg(not(unix))]
fn same_filesystem(_: &Path, _: &Path) -> bool {
    true
}

#[inline]
fn is_rule_file_name(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b".gitignore") || name.eq_ignore_ascii_case(b".gitattributes")
}

#[cfg(not(unix))]
fn mtime_nanos(m: &fs::Metadata) -> Option<u128> {
    m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_nanos())
}

/// Stamp bytes plus the newest file change time seen, which exposes edits too recent to trust.
#[derive(Default)]
struct StampBuf {
    buf: Vec<u8>,
    newest_secs: u64,
    ignore_case: bool,
}

impl StampBuf {
    fn push(&mut self, b: u8) {
        self.buf.push(b);
    }

    fn extend_from_slice(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    fn note_change_time(&mut self, m: &fs::Metadata) {
        #[cfg(unix)]
        let secs = std::os::unix::fs::MetadataExt::ctime(m).max(0) as u64;
        #[cfg(not(unix))]
        let secs = mtime_nanos(m).map_or(u64::MAX, |ns| (ns / 1_000_000_000) as u64);
        self.newest_secs = self.newest_secs.max(secs);
    }
}

/// How much of the repo a stampable command reads, beyond config, `HEAD`, refs, and the index.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StampScope {
    IndexOnly,
    /// `diff --cached` and two-rev `diff`: index/refs plus worktree `.gitattributes`.
    StagedDiff,
    /// Unstaged `diff` or `status -uno`: tracked files and ancestor `.gitattributes`, no worktree walk.
    TrackedWorktreeOnly,
    /// `diff HEAD`: tracked files plus an `attrs_only` worktree walk for `git rm --cached` paths.
    TrackedWorktreePlusAttrs,
    FullWorktreeWithUntracked,
}

#[derive(Clone, Copy)]
struct StampBudget {
    max_index_entries: usize,
    max_parent_dirs: usize,
    max_wt_dirs: usize,
    max_wt_entries: usize,
    max_loose_refs: usize,
    deadline: Duration,
}

impl StampBudget {
    fn for_run(scope: StampScope, last_run_ns: u64) -> Self {
        let slow = last_run_ns >= SLOW_TIER_THRESHOLD_NANOS;
        let max_index_entries = match scope {
            StampScope::IndexOnly => usize::MAX,
            StampScope::StagedDiff => 65_536,
            StampScope::TrackedWorktreeOnly => {
                if slow {
                    16_384
                } else {
                    8_192
                }
            }
            StampScope::TrackedWorktreePlusAttrs => {
                if slow {
                    16_384
                } else {
                    2_048
                }
            }
            StampScope::FullWorktreeWithUntracked => {
                if slow {
                    12_288
                } else {
                    2_048
                }
            }
        };
        if slow {
            Self {
                max_index_entries,
                max_parent_dirs: 1_024,
                max_wt_dirs: 2_048,
                max_wt_entries: 65_536,
                max_loose_refs: 1_024,
                deadline: Duration::from_nanos((last_run_ns / 10).clamp(4_000_000, 16_000_000)),
            }
        } else {
            Self {
                max_index_entries,
                max_parent_dirs: if scope == StampScope::StagedDiff { 1_024 } else { 256 },
                max_wt_dirs: 512,
                max_wt_entries: 16_384,
                max_loose_refs: 256,
                deadline: WORKTREE_STAMP_BUDGET,
            }
        }
    }
}

struct StampSpec {
    scope: StampScope,
    is_diff: bool,
    probe_paths: Vec<PathBuf>,
    extra_trees: Vec<Vec<u8>>,
    scoped_diff_paths: Vec<Vec<u8>>,
}

fn is_clean_literal_rel_path(raw: &[u8]) -> bool {
    !raw.is_empty()
        && !matches!(raw[0], b':' | b'-' | b'/')
        && !raw.iter().any(|&b| matches!(b, 0 | b'\\' | b'*' | b'?' | b'['))
}

fn resolve_scoped_diff_paths(post_dd: &[&[u8]], wt: &Path, start_dir: &Path) -> Vec<Vec<u8>> {
    if !(1..=16).contains(&post_dd.len())
        || env::var_os("GIT_ICASE_PATHSPECS").is_some()
        || !post_dd.iter().all(|&p| is_clean_literal_rel_path(p))
    {
        return Vec::new();
    }
    let Some(prefix) = crate::sys::path_strip_prefix(start_dir, wt) else {
        return Vec::new();
    };
    if !prefix.components().all(|c| matches!(c, std::path::Component::Normal(_))) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(post_dd.len());
    for &raw in post_dd {
        let Some(p) = crate::sys::path_from_os_bytes(raw) else {
            return Vec::new();
        };
        let mut norm = prefix.to_path_buf();
        for comp in p.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(seg) => norm.push(seg),
                _ => return Vec::new(),
            }
        }
        let rel_b: Vec<u8> = norm
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|&b| if cfg!(windows) && b == b'\\' { b'/' } else { b })
            .collect();
        if rel_b.is_empty() {
            return Vec::new();
        }
        if !out.contains(&rel_b) {
            out.push(rel_b);
        }
    }
    out.sort();
    out
}

fn is_safe_diff_endpoint(ep: &[u8]) -> bool {
    if ep.len() == 40 && ep.iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    if ep == b"HEAD" {
        return true;
    }
    ep.starts_with(b"refs/") && std::str::from_utf8(ep).is_ok_and(refs_is_valid_git_ref_name)
}

/// Splits a two-dot revision range `A..B`. Three-dot `A...B` diffs against `merge-base(A, B)`,
/// whose tree is not covered by `[A, B]` in `keep_untracked_in_head`, so it is left unstamped.
fn split_diff_range(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = raw.windows(2).position(|w| w == b"..")?;
    let (a, b) = (&raw[..i], &raw[i + 2..]);
    if a.is_empty() || b.is_empty() || b.starts_with(b".") || contains_subslice(b, b"..") {
        return None;
    }
    Some((a, b))
}

/// The scope of commands whose every input `compute_full_state_stamp` covers. All others (arbitrary
/// rev `diff`, `grep`, `-c` overrides, ...) share only runs that started after they arrived.
fn stamp_scope(args: &[OsString], wt: &Path, start_dir: &Path) -> Option<StampSpec> {
    use StampScope::{
        FullWorktreeWithUntracked, IndexOnly, StagedDiff, TrackedWorktreeOnly,
        TrackedWorktreePlusAttrs,
    };
    const GLOBALS: &str = "-C -P --no-pager --no-optional-locks";
    const STATUS: &str = "-s --short -b --branch -sb -bs --porcelain --porcelain=v1 --porcelain=v2 \
        --porcelain=1 --porcelain=2 --long -z --ahead-behind --no-ahead-behind --renames \
        --no-renames --find-renames --ignore-submodules --ignore-submodules=all";
    const UNTRACKED: &str =
        "-u -unormal -uall --untracked-files --untracked-files=normal --untracked-files=all";
    const NO_UNTRACKED: &str = "-uno --untracked-files=no";
    const CACHED_LS: &str = "-c --cached -s --stage -z -t -v --full-name --deduplicate --abbrev";
    const WORKTREE_LS: &str = "-o --others -co -oc --exclude-standard -m --modified -d --deleted";
    const DIFF: &str = "-p -u --patch -s --no-patch -z --raw --patch-with-raw --patch-with-stat \
        --stat --numstat --shortstat --dirstat --summary --compact-summary --name-only --name-status \
        --full-index --binary -a --text --check --quiet --exit-code -R --color --no-color --no-ext-diff \
        --no-textconv --no-renames --find-renames --find-copies --minimal --patience --histogram \
        --indent-heuristic --no-indent-heuristic --no-prefix --default-prefix -b -w \
        --ignore-space-at-eol --ignore-cr-at-eol --ignore-space-change --ignore-all-space \
        --ignore-blank-lines -W --function-context --relative --no-relative --abbrev --no-abbrev";
    const DIFF_PREFIXES: &str = "-U --unified= --inter-hunk-context= --stat= --stat-width= \
        --stat-count= --stat-name-width= --dirstat= --color= --color-moved --word-diff \
        --diff-filter= --diff-algorithm= -M -C --find-renames= --find-copies= --abbrev= --relative= \
        --src-prefix= --dst-prefix= --ws-error-highlight=";
    let idx = scan_sf_globals(args, None, true)?;
    let globals_ok = args[..idx]
        .iter()
        .map(|a| a.as_encoded_bytes())
        .all(|b| !b.starts_with(b"-") || b.starts_with(b"-C") || flag_in(b, GLOBALS));
    globals_ok.then_some(())?;
    let mut flags = args.get(idx + 1..)?.iter().map(|a| a.as_encoded_bytes());
    match args[idx].as_encoded_bytes() {
        b"status" => {
            let scope = flags.try_fold(FullWorktreeWithUntracked, |scope, b| {
                if flag_in(b, NO_UNTRACKED) {
                    Some(TrackedWorktreeOnly)
                } else if flag_in(b, UNTRACKED) {
                    Some(FullWorktreeWithUntracked)
                } else {
                    let known = flag_in(b, STATUS)
                        || b.starts_with(b"--find-renames=")
                        || (b.starts_with(b"--ignore-submodules=")
                            && !wt.join(".gitmodules").exists());
                    known.then_some(scope)
                }
            })?;
            Some(StampSpec {
                scope,
                is_diff: false,
                probe_paths: Vec::new(),
                extra_trees: Vec::new(),
                scoped_diff_paths: Vec::new(),
            })
        }
        b"ls-files" => {
            let (mut scope, mut untracked, mut excludes) = (IndexOnly, false, false);
            for b in flags {
                untracked |= flag_in(b, "-o --others -co -oc");
                excludes |= b == b"--exclude-standard";
                if flag_in(b, WORKTREE_LS) {
                    scope = FullWorktreeWithUntracked;
                } else {
                    flag_in(b, CACHED_LS).then_some(())?;
                }
            }
            // `stamp_worktree_dirs` skips ignored directories, which a bare `-o` would list.
            (!untracked || excludes).then_some(StampSpec {
                scope,
                is_diff: false,
                probe_paths: Vec::new(),
                extra_trees: Vec::new(),
                scoped_diff_paths: Vec::new(),
            })
        }
        // Only unambiguous revisions (`HEAD`, `refs/...`, or exact 40-hex OIDs) are stamped; pathspecs
        // after `--` only narrow the output.
        b"diff" => {
            let has_gitmodules = wt.join(".gitmodules").exists();
            let (mut staged, mut has_dashdash, mut has_find_copies, mut revs) =
                (false, false, false, Vec::new());
            for b in &mut flags {
                if b == b"--" {
                    has_dashdash = true;
                    break;
                }
                if b.starts_with(b"-") {
                    let is_staged = flag_in(b, "--cached --staged");
                    staged |= is_staged;
                    has_find_copies |= b == b"--find-copies"
                        || b.starts_with(b"--find-copies=")
                        || b == b"-C"
                        || b.starts_with(b"-C");
                    let is_ignore_sub = b == b"--ignore-submodules=all"
                        || ((b == b"--ignore-submodules"
                            || b.starts_with(b"--ignore-submodules="))
                            && !has_gitmodules);
                    (is_staged
                        || is_ignore_sub
                        || flag_in(b, DIFF)
                        || has_any_prefix(b, DIFF_PREFIXES))
                    .then_some(())?;
                } else {
                    if b.is_empty()
                        || b.contains(&b':')
                        || contains_subslice(b, b"@{")
                        || contains_subslice(b, b"^{")
                        || contains_subslice(b, b"^!")
                        || contains_subslice(b, b"^-")
                    {
                        return None;
                    }
                    revs.push(b);
                }
            }
            let post_dd: Vec<&[u8]> = if has_dashdash { flags.collect() } else { Vec::new() };
            let build_probes = |raw_revs: &[&[u8]]| -> Option<Vec<PathBuf>> {
                if has_dashdash {
                    return Some(Vec::new());
                }
                let mut out = Vec::with_capacity(raw_revs.len());
                for &raw in raw_revs {
                    let rel = crate::sys::path_from_os_bytes(raw)?;
                    match fs::symlink_metadata(start_dir.join(&rel)) {
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            out.push(rel);
                        }
                        _ => return None,
                    }
                }
                Some(out)
            };
            let (scope, probe_paths, extra_trees) = match (staged, revs.as_slice()) {
                (true, []) => (StagedDiff, Vec::new(), Vec::new()),
                (true, [r]) if *r == b"HEAD" => {
                    (!has_gitmodules).then_some(())?;
                    (StagedDiff, build_probes(&revs)?, Vec::new())
                }
                (false, []) => {
                    // Two post-`--` paths with zero revisions can trigger Git's implicit
                    // `--no-index` diff when either path escapes the worktree, reading files
                    // outside `TrackedWorktreeOnly`'s stamp domain.
                    (!has_gitmodules && post_dd.len() != 2).then_some(())?;
                    (TrackedWorktreeOnly, Vec::new(), Vec::new())
                }
                (false, [r]) if *r == b"HEAD" => {
                    (!has_gitmodules).then_some(())?;
                    (TrackedWorktreePlusAttrs, build_probes(&revs)?, Vec::new())
                }
                (false, [a, b]) => {
                    (!has_gitmodules && is_safe_diff_endpoint(a) && is_safe_diff_endpoint(b))
                        .then_some(())?;
                    let mut extra = vec![a.to_vec()];
                    if b != a {
                        extra.push(b.to_vec());
                    }
                    (StagedDiff, build_probes(&revs)?, extra)
                }
                (false, [range]) => {
                    (!has_gitmodules).then_some(())?;
                    let (a, b) = split_diff_range(range)?;
                    (is_safe_diff_endpoint(a) && is_safe_diff_endpoint(b)).then_some(())?;
                    let mut extra = vec![a.to_vec()];
                    if b != a {
                        extra.push(b.to_vec());
                    }
                    (StagedDiff, build_probes(&revs)?, extra)
                }
                _ => return None,
            };
            let scoped_diff_paths = if !has_find_copies
                && matches!(scope, TrackedWorktreeOnly | TrackedWorktreePlusAttrs)
            {
                resolve_scoped_diff_paths(&post_dd, wt, start_dir)
            } else {
                Vec::new()
            };
            Some(StampSpec { scope, is_diff: true, probe_paths, extra_trees, scoped_diff_paths })
        }
        _ => None,
    }
}

type ConfigEntry<'a> = (&'a [u8], Option<&'a [u8]>, &'a [u8], Option<&'a [u8]>);

/// Calls `on_entry` with each `(section, subsection, key, value)` of a git config file, lowercasing
/// section and key names. `None` on a syntax error or once `on_entry` returns `None`.
fn parse_git_config(
    raw: &[u8],
    mut on_entry: impl FnMut(ConfigEntry<'_>) -> Option<()>,
) -> Option<()> {
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let mut text = Vec::with_capacity(body.len() + 1);
    for line in body.split(|&b| b == b'\n') {
        text.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        text.push(b'\n');
    }
    let mut it = text.into_iter().peekable();
    let (mut section, mut sub) = (Vec::new(), None::<Vec<u8>>);
    while let Some(c) = it.next() {
        match c {
            _ if c.is_ascii_whitespace() => {}
            b'#' | b';' => while it.next_if(|&b| b != b'\n').is_some() {},
            b'[' => (section, sub) = parse_config_section(&mut it)?,
            _ if c.is_ascii_alphabetic() && !section.is_empty() => {
                let mut key = vec![c.to_ascii_lowercase()];
                while let Some(b) = it.next_if(|&b| b.is_ascii_alphanumeric() || b == b'-') {
                    key.push(b.to_ascii_lowercase());
                }
                while it.next_if(|b| matches!(b, b' ' | b'\t')).is_some() {}
                let val = match it.next()? {
                    b'\n' => None,
                    b'=' => Some(parse_config_value(&mut it)?),
                    _ => return None,
                };
                on_entry((&section, sub.as_deref(), &key, val.as_deref()))?;
            }
            _ => return None,
        }
    }
    Some(())
}

/// Parses `section]`, `section "sub"]`, or the legacy `section.sub]` after an opening `[`.
fn parse_config_section(
    it: &mut Peekable<impl Iterator<Item = u8>>,
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let mut name = Vec::new();
    while let Some(b) = it.next_if(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')) {
        name.push(b.to_ascii_lowercase());
    }
    let dot = name.iter().position(|&b| b == b'.');
    (!name.is_empty() && dot != Some(0)).then_some(())?;
    match it.next()? {
        b']' => {
            let sub = dot.map(|at| name.split_off(at)[1..].to_vec());
            Some((name, sub))
        }
        b' ' | b'\t' if dot.is_none() => {
            while it.next_if(|b| matches!(b, b' ' | b'\t')).is_some() {}
            (it.next()? == b'"').then_some(())?;
            let mut sub = Vec::new();
            loop {
                let (b, escaped) = match it.next()? {
                    b'\\' => (it.next()?, true),
                    b => (b, false),
                };
                match b {
                    b'\n' => return None,
                    b'"' if !escaped => break,
                    _ => sub.push(b),
                }
            }
            (it.next()? == b']').then_some((name, Some(sub)))
        }
        _ => None,
    }
}

/// Parses a value through its newline: quotes, escapes, `\` line continuations, and comments.
fn parse_config_value(it: &mut Peekable<impl Iterator<Item = u8>>) -> Option<Vec<u8>> {
    // `keep` ends at the last byte that is not unquoted trailing whitespace.
    let (mut out, mut keep, mut quoted) = (Vec::new(), 0usize, false);
    loop {
        match it.next()? {
            b'\n' => {
                out.truncate(keep);
                return (!quoted).then_some(out);
            }
            b'#' | b';' if !quoted => while it.next_if(|&b| b != b'\n').is_some() {},
            b'"' => {
                quoted = !quoted;
                keep = out.len();
            }
            b'\\' => {
                out.push(match it.next()? {
                    b'\n' => continue,
                    b @ (b'\\' | b'"') => b,
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'b' => 0x08,
                    _ => return None,
                });
                keep = out.len();
            }
            b if b.is_ascii_whitespace() && !quoted => {
                if !out.is_empty() {
                    out.push(b);
                }
            }
            b => {
                out.push(b);
                keep = out.len();
            }
        }
    }
}

/// Resolves a config path value against `base`. `None` for forms only `git` can expand.
fn resolve_config_path(base: &Path, home: &Path, val: &[u8]) -> Option<PathBuf> {
    let in_home =
        val.strip_prefix(b"~/").or_else(|| val.strip_prefix(b"~\\").filter(|_| cfg!(windows)));
    if let Some(mut rest) = in_home {
        while let Some((&b, tail)) = rest.split_first() {
            if b == b'/' || (cfg!(windows) && b == b'\\') {
                rest = tail;
            } else {
                break;
            }
        }
        (!rest.is_empty() && !has_any_prefix(rest, "~ %( :(")).then_some(())?;
        let rel = crate::sys::path_from_os_bytes(rest)?;
        if !crate::sys::is_clean_tilde_rel_path(&rel) {
            return None;
        }
        return Some(home.join(rel));
    }
    let plain = !val.is_empty() && !has_any_prefix(val, "~ %( :(");
    plain.then_some(())?;
    Some(base.join(crate::sys::path_from_os_bytes(val)?))
}

/// Contents of `p`, empty when it does not exist, `None` when it cannot be read in full.
fn read_or_empty(p: &Path, cap: usize) -> Option<Vec<u8>> {
    match read_bounded_regular_file(p, cap) {
        Ok(raw) => Some(raw),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

/// Stamps a config file plus every file it names. `depth` counts the `include.path` hops to it.
fn stamp_config_file(
    acc: &mut StampBuf,
    path: &Path,
    ctx: (&RepoStampInputs, &Path),
    depth: u8,
) -> Option<()> {
    let raw = read_or_empty(path, MAX_CONFIG)?;
    push_framed_bytes(&mut acc.buf, &raw);
    parse_git_config(&raw, |entry| {
        if let (b"include", None, b"path", val) = entry {
            let included = resolve_config_path(path.parent()?, ctx.1, val?)?;
            (depth < 2).then_some(())?;
            return stamp_config_file(acc, &included, ctx, depth + 1);
        }
        stamp_config_entry(acc, entry, ctx)
    })
}

/// Stamps the file a setting names. `None` for settings that run programs or read files left unstamped.
fn stamp_config_entry(
    acc: &mut StampBuf,
    (section, sub, key, val): ConfigEntry<'_>,
    (inp, home): (&RepoStampInputs, &Path),
) -> Option<()> {
    let reads_wt = matches!(
        inp.stamp_scope,
        Some(
            StampScope::TrackedWorktreeOnly
                | StampScope::TrackedWorktreePlusAttrs
                | StampScope::FullWorktreeWithUntracked
        )
    );
    match (section, sub.is_some(), key) {
        (b"include" | b"includeif", _, b"path") | (b"core", false, b"worktree") => None,
        (b"core", false, b"fsmonitor") => {
            let v = val?.to_ascii_lowercase();
            (v.is_empty() || flag_in(&v, "false 0 no off")).then_some(())
        }
        (b"core", false, b"ignorecase") => {
            let truthy = val.is_none_or(|v| {
                let lc = v.to_ascii_lowercase();
                !lc.is_empty() && !flag_in(&lc, "false 0 no off")
            });
            if truthy {
                acc.ignore_case = true;
            }
            Some(())
        }
        (b"core", false, b"excludesfile" | b"attributesfile") if !val?.is_empty() => {
            let named = resolve_config_path(&inp.wt, home, val?)?;
            push_framed_bytes(&mut acc.buf, &read_or_empty(&named, MAX_CONFIG)?);
            Some(())
        }
        (b"diff", false, b"orderfile") => val?.is_empty().then_some(()),
        (b"diff", false, b"external") | (b"diff", true, b"textconv" | b"command")
            if inp.is_diff =>
        {
            val?.is_empty().then_some(())
        }
        (b"diff", false, b"submodule") if inp.is_diff => (val? == b"short").then_some(()),
        (b"filter", true, b"clean" | b"process") if reads_wt => val?.is_empty().then_some(()),
        _ => Some(()),
    }
}

/// Vets settings passed as `GIT_CONFIG_{COUNT,KEY_<n>,VALUE_<n>}`, whose values are already part of the
/// flight key. Any other `GIT_CONFIG*` variable moves or hides config files, so it blocks stamping.
fn stamp_env_config(acc: &mut StampBuf, ctx: (&RepoStampInputs, &Path)) -> Option<()> {
    for (name, setting) in env::vars_os() {
        let Some(kind) = name.as_encoded_bytes().strip_prefix(b"GIT_CONFIG") else { continue };
        let Some(n) = kind.strip_prefix(b"_KEY_") else {
            (kind == b"_COUNT" || kind.starts_with(b"_VALUE_")).then_some(())?;
            continue;
        };
        let val = env::var_os(format!("GIT_CONFIG_VALUE_{}", std::str::from_utf8(n).ok()?))?;
        let full = setting.as_encoded_bytes();
        let (first, last) =
            (full.iter().position(|&b| b == b'.')?, full.iter().rposition(|&b| b == b'.')?);
        let (section, key) =
            (full[..first].to_ascii_lowercase(), full[last + 1..].to_ascii_lowercase());
        let sub = (first < last).then(|| &full[first + 1..last]);
        stamp_config_entry(acc, (&section, sub, &key, Some(val.as_encoded_bytes())), ctx)?;
    }
    Some(())
}

fn push_meta_fields(acc: &mut StampBuf, cm: &fs::Metadata) {
    acc.note_change_time(cm);
    acc.extend_from_slice(&cm.len().to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        acc.extend_from_slice(&cm.mode().to_le_bytes());
        let (mt, mtn, ct, ctn) =
            (cm.mtime() as u64, cm.mtime_nsec() as u64, cm.ctime() as u64, cm.ctime_nsec() as u64);
        for v in [cm.ino(), mt, mtn, ct, ctn] {
            acc.extend_from_slice(&v.to_le_bytes());
        }
    }
    #[cfg(not(unix))]
    if let Some(ns) = mtime_nanos(cm) {
        acc.extend_from_slice(&ns.to_le_bytes());
    }
}

/// Returns whether `p` exists (without following symlinks).
fn hash_meta_full_into(acc: &mut StampBuf, p: &Path) -> bool {
    let Ok(cm) = fs::symlink_metadata(p) else {
        acc.push(0);
        return false;
    };
    acc.push(1);
    push_meta_fields(acc, &cm);
    true
}

/// Hashes `p` and, if `p` is a symlink (e.g. `git-new-workdir` or symlinked `.git/info/attributes`),
/// also hashes the followed target metadata and change time because stock `git` follows `.git/` links.
fn hash_git_meta_into(acc: &mut StampBuf, p: &Path) -> bool {
    let Ok(cm) = fs::symlink_metadata(p) else {
        acc.push(0);
        return false;
    };
    acc.push(1);
    push_meta_fields(acc, &cm);
    if cm.file_type().is_symlink() {
        if let Ok(tm) = fs::metadata(p) {
            acc.push(1);
            push_meta_fields(acc, &tm);
        } else {
            acc.push(0);
        }
    }
    true
}

fn hash_small_file_contents_into(acc: &mut StampBuf, p: &Path, cap: usize) {
    let newest_before = acc.newest_secs;
    if hash_git_meta_into(acc, p)
        && let Ok(b) = read_bounded_regular_file(p, cap)
    {
        // Hashing the contents catches any edit, however recent, so file times need no 2 s margin.
        acc.newest_secs = newest_before;
        acc.extend_from_slice(&(b.len() as u32).to_le_bytes());
        acc.extend_from_slice(&b);
    }
}

fn hash_loose_refs_bounded(acc: &mut StampBuf, refs_root: &Path, rem: &mut usize) -> Option<()> {
    if !refs_root.exists() {
        return Some(());
    }
    let max_dirs = (*rem / 2).max(128);
    let (mut q, mut files, mut dirs) =
        (VecDeque::from([refs_root.to_path_buf()]), Vec::new(), 0usize);
    while let Some(dir) = q.pop_front() {
        dirs += 1;
        (dirs <= max_dirs).then_some(())?;
        for ent in fs::read_dir(&dir).ok()?.flatten() {
            let ft = ent.file_type().ok()?;
            let p = ent.path();
            if ft.is_dir() || (ft.is_symlink() && fs::metadata(&p).is_ok_and(|m| m.is_dir())) {
                q.push_back(p);
            } else {
                *rem = rem.checked_sub(1)?;
                files.push(p);
            }
        }
    }
    files.sort();
    for fp in files {
        acc.extend_from_slice(fp.as_os_str().as_encoded_bytes());
        acc.push(0);
        hash_small_file_contents_into(acc, &fp, 256);
    }
    Some(())
}

/// Root directories (`target`, `node_modules`, ...) that the root `.gitignore` names literally, so
/// `git` never reports untracked files below them. Any `!` rule or case-insensitive filesystem/config
/// turns this off.
fn root_ignored_names(wt_root: &Path, ignore_case: bool) -> HashSet<Vec<u8>> {
    if cfg!(any(target_os = "macos", windows)) || ignore_case {
        return HashSet::new();
    }
    let p = wt_root.join(".gitignore");
    // `git` does not follow a symlinked `.gitignore`.
    let is_file = fs::symlink_metadata(&p).is_ok_and(|m| m.is_file());
    let rules = is_file.then(|| read_bounded_regular_file(&p, MAX_ATTRS).ok()).flatten();
    let rules = rules.unwrap_or_default();
    let lines = || rules.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    if lines().any(|l| l.starts_with(b"!")) {
        return HashSet::new();
    }
    let is_literal = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    lines()
        .map(|l| l.strip_prefix(b"/").unwrap_or(l))
        .map(|l| l.strip_suffix(b"/").unwrap_or(l))
        .filter(|l| l.iter().all(is_literal))
        .map(<[u8]>::to_vec)
        .collect()
}

/// Drops from `ignored` the directories that `HEAD` (or `inp.extra_trees` for two-rev diffs) tracks.
/// After `git rm -r --cached` or across revisions, their `.gitattributes` still shape `diff`, though
/// neither the index nor `status` mentions them.
fn keep_untracked_in_head(
    inp: &RepoStampInputs,
    ignored: HashSet<Vec<u8>>,
    deadline: Instant,
) -> Option<HashSet<Vec<u8>>> {
    let in_budget = || (Instant::now() < deadline).then_some(());
    in_budget()?;
    let mut existing = Vec::with_capacity(ignored.len().min(64));
    for (i, name) in ignored.into_iter().enumerate() {
        if (i & 63) == 0 {
            in_budget()?;
        }
        if !name.is_empty()
            && crate::sys::path_from_os_bytes(&name).is_some_and(|p| inp.wt.join(p).is_dir())
        {
            existing.push(name);
        }
    }
    if existing.is_empty() {
        return Some(HashSet::new());
    }
    in_budget()?;
    let cwd = [inp.wt.clone().into_os_string()];
    let repo =
        RepoContext::resolve_refs_only(&inp.git_bin, &[], &cwd, None, &ConfigFacts::default())?;
    in_budget()?;
    // Replacement refs could swap in a different tree than the one read here.
    let replaced = repo.cfg.index_off || inp.canon_common.join("refs/replace").exists();
    (!replaced && !repo.cfg.passthrough_only).then_some(())?;
    let odb = GitOdb::open_fast(&inp.canon_common)?;
    in_budget()?;
    let mut trees: Vec<Oid20> = Vec::with_capacity(inp.extra_trees.len().max(1));
    if inp.extra_trees.is_empty() {
        trees.push(odb.peel_to_tree_oid(&repo.head_oid?)?);
    } else {
        for rev in &inp.extra_trees {
            in_budget()?;
            let oid = if rev.as_slice() == b"HEAD" {
                repo.head_oid?
            } else if let Some(h) = parse_hex_oid(rev) {
                h
            } else {
                let s = std::str::from_utf8(rev).ok()?;
                repo.resolve_exact_ref_unpeeled(s).ok()??
            };
            if oid == EMPTY_TREE_OID {
                continue;
            }
            let t = odb.peel_to_tree_oid(&oid)?;
            if t != EMPTY_TREE_OID && !trees.contains(&t) {
                trees.push(t);
            }
        }
    }
    let mut untracked = HashSet::with_capacity(existing.len());
    for name in existing {
        in_budget()?;
        let mut tracked = false;
        for tree in &trees {
            if odb.lookup_tree_path_entry(tree, &[name.as_slice()], false)?.is_some() {
                tracked = true;
                break;
            }
        }
        if !tracked {
            untracked.insert(name);
        }
    }
    in_budget()?;
    Some(untracked)
}

fn index_matches_head_tree(inp: &RepoStampInputs, idx_bytes: &[u8], deadline: Instant) -> bool {
    if Instant::now() >= deadline {
        return false;
    }
    let cwd = [inp.wt.clone().into_os_string()];
    let Some(repo) =
        RepoContext::resolve_refs_only(&inp.git_bin, &[], &cwd, None, &ConfigFacts::default())
    else {
        return false;
    };
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || inp.canon_common.join("refs/replace").exists()
        || Instant::now() >= deadline
    {
        return false;
    }
    let Some(head_oid) = repo.head_oid else { return false };
    let Some(odb) = GitOdb::open_fast(&inp.canon_common) else { return false };
    let Some(head_tree) = odb.peel_to_tree_oid(&head_oid) else { return false };
    if inp.scoped_diff_paths.is_empty() {
        RepoContext::dircache_bytes_match_clean_tree(idx_bytes, &head_tree)
    } else {
        RepoContext::dircache_entries_match_clean_tree(idx_bytes, &head_tree)
    }
}

fn dir_already_stamped_attrs(dir: &Path, wt_root: &Path, seen_dirs: &HashSet<Vec<u8>>) -> bool {
    let Some(rel) = crate::sys::path_strip_prefix(dir, wt_root) else { return false };
    let rel_b = rel.as_os_str().as_encoded_bytes();
    if rel_b.is_empty() {
        return true;
    }
    #[cfg(unix)]
    {
        seen_dirs.contains(rel_b)
    }
    #[cfg(not(unix))]
    {
        let norm: Vec<u8> = rel_b.iter().map(|&b| if b == b'\\' { b'/' } else { b }).collect();
        seen_dirs.contains(&norm)
    }
}

/// Walks the worktree outside root-ignored directories. Stamps every directory that can hold untracked
/// files (its times change when entries appear or vanish) and every ignore file, or with `attrs_only`
/// just each directory's `.gitattributes`.
fn stamp_worktree_dirs(
    acc: &mut StampBuf,
    inp: &RepoStampInputs,
    attrs_only: bool,
    seen_dirs: &HashSet<Vec<u8>>,
    (budget, deadline): (StampBudget, Instant),
) -> Option<()> {
    let in_budget = || (Instant::now() < deadline).then_some(());
    let wt_root = inp.wt.as_path();
    let ignore_case = cfg!(any(target_os = "macos", windows)) || acc.ignore_case;
    let mut ignored = root_ignored_names(wt_root, ignore_case);
    if attrs_only {
        ignored = keep_untracked_in_head(inp, ignored, deadline)?;
    }
    let (mut q, mut dirs, mut rule_files, mut entries) =
        (VecDeque::from([wt_root.to_path_buf()]), Vec::new(), Vec::new(), 0usize);
    while let Some(dir) = q.pop_front() {
        (dirs.len() < budget.max_wt_dirs).then_some(())?;
        if (dirs.len() & 63) == 0 {
            in_budget()?;
        }
        for ent in fs::read_dir(&dir).ok()?.flatten() {
            let name = ent.file_name();
            let nb = name.as_encoded_bytes();
            if nb == b".git" || (ignore_case && nb.eq_ignore_ascii_case(b".git")) {
                continue;
            }
            entries += 1;
            (entries <= budget.max_wt_entries).then_some(())?;
            if (entries & 63) == 0 {
                in_budget()?;
            }
            let kind = ent.file_type().ok()?;
            if kind.is_dir() {
                if dir != wt_root || !ignored.contains(nb) {
                    q.push_back(ent.path());
                }
            } else if attrs_only {
                // `git` would read attributes through a link that replaced a directory `HEAD` tracks.
                (!kind.is_symlink() || !ent.path().is_dir()).then_some(())?;
            } else if is_rule_file_name(nb) {
                rule_files.push(ent.path());
            }
        }
        dirs.push(dir);
    }
    if attrs_only {
        // Probed by name, not matched in the listing, as names may be case-insensitive.
        // Skip directories whose `.gitattributes` were already hashed by `stamp_index_paths`.
        for (i, dir) in dirs.drain(..).enumerate() {
            if (i & 63) == 0 {
                in_budget()?;
            }
            if dir_already_stamped_attrs(&dir, wt_root, seen_dirs) {
                continue;
            }
            let attr = dir.join(".gitattributes");
            if fs::symlink_metadata(&attr).is_ok() {
                rule_files.push(attr);
            }
        }
    }
    dirs.sort();
    rule_files.sort();
    for (paths, is_dir) in [(dirs, true), (rule_files, false)] {
        for (i, p) in paths.into_iter().enumerate() {
            if (i & 63) == 0 {
                in_budget()?;
            }
            push_framed_bytes(&mut acc.buf, p.as_os_str().as_encoded_bytes());
            if is_dir {
                hash_meta_full_into(acc, &p);
            } else {
                hash_small_file_contents_into(acc, &p, MAX_ATTRS);
            }
        }
    }
    Some(())
}

/// Stamps what `scope` reads at the index's paths: tracked files and their parent directories for
/// worktree scopes, and every such directory's `.gitattributes`, tracked or not. Returns the
/// relative directory paths already hashed so `stamp_worktree_dirs` does not re-probe them.
fn stamp_index_paths(
    acc: &mut StampBuf,
    idx_bytes: &[u8],
    wt: &Path,
    (scope, budget, deadline): (StampScope, StampBudget, Instant),
) -> Option<HashSet<Vec<u8>>> {
    let reads_files = scope != StampScope::StagedDiff;
    let (max_entries, max_dirs) = (budget.max_index_entries, budget.max_parent_dirs);
    let stamp_dir = |acc: &mut StampBuf, dir: &Path| {
        if reads_files {
            hash_meta_full_into(acc, dir);
        }
        hash_small_file_contents_into(acc, &dir.join(".gitattributes"), MAX_ATTRS);
    };
    stamp_dir(acc, wt);
    let (mut seen_dirs, mut last_parent, mut idx_n) =
        (HashSet::<Vec<u8>>::with_capacity(64), Vec::new(), 0usize);
    let aborted =
        crate::index::scan_dircache_bytes(idx_bytes, max_entries, |rel_b, mode, _, _, _| {
            if reads_files {
                if (mode & 0o170000) == 0o160000
                    || ((idx_n & 63) == 0 && Instant::now() >= deadline)
                {
                    return true;
                }
                idx_n += 1;
                let Some(rel_p) = crate::sys::path_from_os_bytes(rel_b) else { return true };
                let joined = wt.join(rel_p);
                let name = rel_b.rsplit(|&b| b == b'/').next().unwrap_or(rel_b);
                if is_rule_file_name(name) {
                    hash_small_file_contents_into(acc, &joined, MAX_ATTRS);
                } else {
                    hash_meta_full_into(acc, &joined);
                }
            }
            // Index entries are sorted, so most share the previous entry's directory.
            let parent = &rel_b[..rel_b.iter().rposition(|&c| c == b'/').unwrap_or(0)];
            if parent == last_parent.as_slice() {
                return false;
            }
            last_parent.clear();
            last_parent.extend_from_slice(parent);
            let mut slash_scan = rel_b;
            while let Some(slash) = slash_scan.iter().rposition(|&c| c == b'/') {
                let parent_b = &slash_scan[..slash];
                slash_scan = parent_b;
                if parent_b.is_empty() || seen_dirs.contains(parent_b) {
                    break;
                }
                let Some(dir_p) = crate::sys::path_from_os_bytes(parent_b) else { return true };
                if seen_dirs.len() >= max_dirs
                    || ((seen_dirs.len() & 63) == 0 && Instant::now() >= deadline)
                {
                    return true;
                }
                seen_dirs.insert(parent_b.to_vec());
                stamp_dir(acc, &wt.join(dir_p));
            }
            false
        })?;
    (!aborted).then_some(seen_dirs)
}

fn path_matches_scoped(entry: &[u8], rel: &[u8], ignore_case: bool) -> bool {
    if entry.len() == rel.len() {
        if ignore_case { entry.eq_ignore_ascii_case(rel) } else { entry == rel }
    } else if entry.len() > rel.len() && entry[rel.len()] == b'/' {
        if ignore_case {
            entry[..rel.len()].eq_ignore_ascii_case(rel)
        } else {
            &entry[..rel.len()] == rel
        }
    } else {
        false
    }
}

/// Stamps only the target paths, their ancestors, any targeted subtrees, and matching index entries
/// for `git diff [HEAD] -- <paths...>`, avoiding full-index `lstat` walks on huge monorepos.
fn stamp_scoped_diff_paths(
    acc: &mut StampBuf,
    idx_bytes: &[u8],
    wt: &Path,
    scoped_paths: &[Vec<u8>],
    (budget, deadline): (StampBudget, Instant),
) -> Option<()> {
    fn stamp_dir_with_attrs(acc: &mut StampBuf, dir: &Path) {
        hash_meta_full_into(acc, dir);
        hash_small_file_contents_into(acc, &dir.join(".gitattributes"), MAX_ATTRS);
    }

    let in_budget = || (Instant::now() < deadline).then_some(());
    let ignore_case = cfg!(any(target_os = "macos", windows)) || acc.ignore_case;
    if ignore_case && scoped_paths.iter().any(|p| !p.is_ascii()) {
        return None;
    }
    stamp_dir_with_attrs(acc, wt);

    let mut seen_dirs = HashSet::<Vec<u8>>::with_capacity(32);
    let mut stamp_ancestors = |acc: &mut StampBuf, rel_b: &[u8]| -> Option<()> {
        let mut slash_scan = rel_b;
        while let Some(slash) = slash_scan.iter().rposition(|&c| c == b'/') {
            let parent_b = &slash_scan[..slash];
            slash_scan = parent_b;
            if parent_b.is_empty() || seen_dirs.contains(parent_b) {
                break;
            }
            (seen_dirs.len() < budget.max_parent_dirs).then_some(())?;
            if (seen_dirs.len() & 63) == 0 {
                in_budget()?;
            }
            let dir_p = wt.join(crate::sys::path_from_os_bytes(parent_b)?);
            if fs::symlink_metadata(&dir_p).is_ok_and(|m| m.file_type().is_symlink()) {
                return None;
            }
            seen_dirs.insert(parent_b.to_vec());
            stamp_dir_with_attrs(acc, &dir_p);
        }
        Some(())
    };

    let (mut total_dirs, mut total_entries) = (0usize, 0usize);
    for rel_b in scoped_paths {
        in_budget()?;
        stamp_ancestors(acc, rel_b)?;
        let target = wt.join(crate::sys::path_from_os_bytes(rel_b)?);
        push_framed_bytes(&mut acc.buf, rel_b);
        match fs::symlink_metadata(&target) {
            Ok(m) if m.file_type().is_dir() => {
                let (mut q, mut dirs, mut files, mut rule_files) =
                    (VecDeque::from([target]), Vec::new(), Vec::new(), Vec::new());
                while let Some(dir) = q.pop_front() {
                    (total_dirs < budget.max_wt_dirs).then_some(())?;
                    total_dirs += 1;
                    if (total_dirs & 63) == 0 {
                        in_budget()?;
                    }
                    for ent in fs::read_dir(&dir).ok()?.flatten() {
                        let name = ent.file_name();
                        let nb = name.as_encoded_bytes();
                        if nb == b".git" || (ignore_case && nb.eq_ignore_ascii_case(b".git")) {
                            continue;
                        }
                        total_entries += 1;
                        (total_entries <= budget.max_wt_entries).then_some(())?;
                        if (total_entries & 63) == 0 {
                            in_budget()?;
                        }
                        let kind = ent.file_type().ok()?;
                        if kind.is_dir() {
                            q.push_back(ent.path());
                        } else if kind.is_symlink() && ent.path().is_dir() {
                            return None;
                        } else if is_rule_file_name(nb) {
                            rule_files.push(ent.path());
                        } else {
                            files.push(ent.path());
                        }
                    }
                    dirs.push(dir);
                }
                dirs.sort();
                files.sort();
                rule_files.sort();
                for (i, d) in dirs.into_iter().enumerate() {
                    if (i & 63) == 0 {
                        in_budget()?;
                    }
                    push_framed_bytes(&mut acc.buf, d.as_os_str().as_encoded_bytes());
                    stamp_dir_with_attrs(acc, &d);
                }
                for (i, f) in files.into_iter().enumerate() {
                    if (i & 63) == 0 {
                        in_budget()?;
                    }
                    push_framed_bytes(&mut acc.buf, f.as_os_str().as_encoded_bytes());
                    hash_meta_full_into(acc, &f);
                }
                for (i, rf) in rule_files.into_iter().enumerate() {
                    if (i & 63) == 0 {
                        in_budget()?;
                    }
                    push_framed_bytes(&mut acc.buf, rf.as_os_str().as_encoded_bytes());
                    hash_small_file_contents_into(acc, &rf, MAX_ATTRS);
                }
            }
            _ => {
                let name = rel_b.rsplit(|&b| b == b'/').next().unwrap_or(rel_b);
                if is_rule_file_name(name) {
                    hash_small_file_contents_into(acc, &target, MAX_ATTRS);
                } else {
                    hash_meta_full_into(acc, &target);
                }
            }
        }
    }

    let (mut matched_n, mut scanned_n) = (0usize, 0usize);
    let aborted = crate::index::scan_dircache_bytes(idx_bytes, 262_144, |rel_b, mode, _, _, _| {
        scanned_n += 1;
        if (scanned_n & 4095) == 0 && Instant::now() >= deadline {
            return true;
        }
        if !scoped_paths.iter().any(|sp| path_matches_scoped(rel_b, sp, ignore_case)) {
            return false;
        }
        if (mode & 0o170000) == 0o160000
            || matched_n >= budget.max_index_entries
            || ((matched_n & 63) == 0 && Instant::now() >= deadline)
        {
            return true;
        }
        matched_n += 1;
        let Some(rel_p) = crate::sys::path_from_os_bytes(rel_b) else { return true };
        let joined = wt.join(rel_p);
        let name = rel_b.rsplit(|&b| b == b'/').next().unwrap_or(rel_b);
        if is_rule_file_name(name) {
            hash_small_file_contents_into(acc, &joined, MAX_ATTRS);
        } else {
            hash_meta_full_into(acc, &joined);
        }
        stamp_ancestors(acc, rel_b).is_none()
    })?;
    (!aborted).then_some(())
}

struct RepoStampInputs {
    git_bin: PathBuf,
    canon_gd: PathBuf,
    canon_common: PathBuf,
    wt: PathBuf,
    start_dir: PathBuf,
    idx_path: PathBuf,
    /// `None` when the command reads something the stamp does not cover.
    stamp_scope: Option<StampScope>,
    is_diff: bool,
    probe_paths: Vec<PathBuf>,
    extra_trees: Vec<Vec<u8>>,
    scoped_diff_paths: Vec<Vec<u8>>,
}

/// Cheap repo identity (no index read, no worktree scan) plus the full stamp's inputs.
fn repo_scope_hash(git_bin: &Path, args: &[OsString]) -> Option<(u64, RepoStampInputs)> {
    let boot_nonce = boot_session_nonce();
    if boot_nonce == 0
        || [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        ]
        .iter()
        .any(|k| env::var_os(k).is_some())
    {
        return None;
    }
    let orig_cwd = env::current_dir().ok()?;
    let mut cur = orig_cwd.clone();
    scan_sf_globals(args, Some(&mut cur), true)?;
    let mut cur = crate::sys::strip_win_verbatim(fs::canonicalize(&cur).ok()?);
    let start_dir = cur.clone();

    let git_dir = loop {
        let cand = cur.join(".git");
        if let Ok(m) = fs::metadata(&cand) {
            if m.is_dir() {
                break cand;
            } else if m.is_file()
                && let Ok(raw) = read_bounded_regular_file(&cand, 4096)
                && let Some(rest) = raw.strip_prefix(b"gitdir: ")
                && let Ok(s) = std::str::from_utf8(rest.trim_ascii_end())
            {
                break if Path::new(s).is_absolute() { PathBuf::from(s) } else { cur.join(s) };
            }
        }
        if cur.join("HEAD").is_file()
            && cur.join("objects").is_dir()
            && (cur.join("refs").is_dir() || cur.join("reftable").is_dir())
        {
            return None;
        }
        let prev = cur.clone();
        if !cur.pop() || !same_filesystem(&prev, &cur) {
            return None;
        }
    };

    let canon_gd = crate::sys::strip_win_verbatim(fs::canonicalize(&git_dir).unwrap_or(git_dir));
    let canon_common = read_bounded_regular_file(&canon_gd.join("commondir"), 4096)
        .ok()
        .and_then(|raw| {
            let s = std::str::from_utf8(raw.trim_ascii_end()).ok().filter(|s| !s.is_empty())?;
            let joined =
                if Path::new(s).is_absolute() { PathBuf::from(s) } else { canon_gd.join(s) };
            Some(crate::sys::strip_win_verbatim(fs::canonicalize(&joined).unwrap_or(joined)))
        })
        .unwrap_or_else(|| canon_gd.clone());

    // `core.worktree` moves the worktree away from the directory found above.
    for cfg in [canon_common.join("config"), canon_gd.join("config.worktree")] {
        parse_git_config(&read_or_empty(&cfg, MAX_CONFIG)?, |(section, sub, key, _)| {
            (section != b"core" || sub.is_some() || key != b"worktree").then_some(())
        })?;
    }

    let mut id = Vec::with_capacity(512);
    id.extend_from_slice(&boot_nonce.to_le_bytes());
    for p in [&canon_gd, &canon_common, &cur, &start_dir] {
        push_framed_bytes(&mut id, p.as_os_str().as_encoded_bytes());
    }
    #[cfg(unix)]
    if let Ok(m) = fs::metadata(&canon_gd) {
        use std::os::unix::fs::MetadataExt;
        id.extend_from_slice(&m.dev().to_le_bytes());
        id.extend_from_slice(&m.ino().to_le_bytes());
    }
    let idx_path = match env::var_os("GIT_INDEX_FILE") {
        Some(os) if os.is_empty() => return None,
        Some(os) if Path::new(&os).is_absolute() => PathBuf::from(os),
        Some(os) => cur.join(os),
        None => canon_gd.join("index"),
    };
    let spec = stamp_scope(args, &cur, &start_dir);
    let (stamp_scope, is_diff, probe_paths, extra_trees, scoped_diff_paths) = match spec {
        Some(s) => (Some(s.scope), s.is_diff, s.probe_paths, s.extra_trees, s.scoped_diff_paths),
        None => (None, false, Vec::new(), Vec::new(), Vec::new()),
    };
    let git_bin = git_bin.to_path_buf();
    let inputs = RepoStampInputs {
        git_bin,
        canon_gd,
        canon_common,
        wt: cur,
        start_dir,
        idx_path,
        stamp_scope,
        is_diff,
        probe_paths,
        extra_trees,
        scoped_diff_paths,
    };
    Some((fnv1a_128(&id) as u64, inputs))
}

fn compute_full_state_stamp_timed(inp: &RepoStampInputs, last_run_ns: u64) -> TimedStamp {
    let t0 = Instant::now();
    let outcome = compute_full_state_stamp(inp, last_run_ns);
    TimedStamp {
        outcome,
        elapsed_ns: t0.elapsed().as_nanos() as u64,
        last_run_ns,
        cooldown_until_ms: None,
    }
}

/// Non-zero stamp (normalized away from `0`, `1`, and `STAMP_COOLDOWN_TAG`) of everything a
/// stampable command reads: config, `HEAD`, refs, index, ignore rules, and (when needed) the
/// bounded worktree. Distinguishes `< 2s` unsettled edits from structural budget/config rejections
/// so oversized repos skip futile re-walks during cooldown.
fn compute_full_state_stamp(inp: &RepoStampInputs, last_run_ns: u64) -> StampOutcome {
    let mut unsettled = false;
    match compute_full_state_stamp_inner(inp, last_run_ns, &mut unsettled) {
        Some(v) => StampOutcome::Valid(v),
        None if unsettled => StampOutcome::Unsettled,
        None => StampOutcome::Unsupported,
    }
}

const EXTERNAL_GIT_REPO_OVERRIDE_ENVS: &[&str] = &[
    "GIT_GRAFT_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_REFERENCE_BACKEND",
];

fn compute_full_state_stamp_inner(
    inp: &RepoStampInputs,
    last_run_ns: u64,
    unsettled: &mut bool,
) -> Option<u64> {
    const MID_OPERATION: &str = "MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD BISECT_LOG BISECT_START \
        rebase-merge rebase-apply sequencer";
    const SYSTEM_CONFIGS: &str = "/etc/gitconfig /usr/local/etc/gitconfig \
        /opt/homebrew/etc/gitconfig /home/linuxbrew/.linuxbrew/etc/gitconfig";
    const COMMON_FILES: &str = "packed-refs reftable/tables.list info/attributes info/grafts \
        shallow logs/refs/stash objects/pack";
    let scope = inp.stamp_scope?;
    if EXTERNAL_GIT_REPO_OVERRIDE_ENVS.iter().any(|k| env::var_os(k).is_some()) {
        return None;
    }
    let scoped = !inp.scoped_diff_paths.is_empty();
    let budget = StampBudget::for_run(scope, last_run_ns);
    // The 12-byte header rules out large repos in microseconds, before any other file is read.
    let mut idx_hdr = [0u8; 12];
    open_nonblocking_ro(&inp.idx_path).ok()?.read_exact(&mut idx_hdr).ok()?;
    let entries = u32::from_be_bytes(idx_hdr[8..].try_into().ok()?) as usize;
    let max_dirc_entries = if scoped { 262_144 } else { budget.max_index_entries };
    (idx_hdr.starts_with(b"DIRC") && entries <= max_dirc_entries).then_some(())?;
    let now_secs = std::time::UNIX_EPOCH.elapsed().ok()?.as_secs();
    let (gd, common) = (&inp.canon_gd, &inp.canon_common);
    if MID_OPERATION.split_ascii_whitespace().any(|f| fs::symlink_metadata(gd.join(f)).is_ok()) {
        return None;
    }

    let mut acc = StampBuf::default();
    let home = crate::sys::user_home_dir()?;
    let xdg = match env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(v) => {
            let p = PathBuf::from(v);
            p.is_absolute().then(|| p.join("git"))?
        }
        None => home.join(".config").join("git"),
    };
    let mut system: Vec<PathBuf> =
        SYSTEM_CONFIGS.split_ascii_whitespace().map(PathBuf::from).collect();
    // `git` built with its own prefix (Nix, pkgsrc, Git for Windows) reads that prefix's `etc`.
    push_system_config_paths(&inp.git_bin, &mut system);
    system.sort_unstable();
    system.dedup();
    let configs = [
        common.join("config"),
        gd.join("config.worktree"),
        home.join(".gitconfig"),
        xdg.join("config"),
    ];
    let ctx = (inp, home.as_path());
    stamp_env_config(&mut acc, ctx)?;
    for p in configs.iter().chain(&system) {
        stamp_config_file(&mut acc, p, ctx, 0)?;
    }
    let rules = [common.join("info/exclude"), xdg.join("ignore"), xdg.join("attributes")];
    for p in rules.into_iter().chain(system.iter().map(|p| p.with_file_name("gitattributes"))) {
        push_framed_bytes(&mut acc.buf, &read_or_empty(&p, MAX_CONFIG)?);
    }

    hash_small_file_contents_into(&mut acc, &inp.wt.join(".gitmodules"), MAX_ATTRS);
    hash_small_file_contents_into(&mut acc, &gd.join("HEAD"), 512);
    hash_git_meta_into(&mut acc, &gd.join("logs").join("HEAD"));
    let mut ref_budget = budget.max_loose_refs;
    hash_loose_refs_bounded(&mut acc, &common.join("refs"), &mut ref_budget)?;
    if common != gd {
        hash_loose_refs_bounded(&mut acc, &gd.join("refs"), &mut ref_budget)?;
        hash_git_meta_into(&mut acc, &gd.join("info/attributes"));
        hash_git_meta_into(&mut acc, &gd.join("reftable").join("tables.list"));
    }
    for rel in COMMON_FILES.split_ascii_whitespace() {
        hash_git_meta_into(&mut acc, &common.join(rel));
    }
    for rel in &inp.probe_paths {
        hash_meta_full_into(&mut acc, &inp.start_dir.join(rel));
    }
    // Hash index metadata (catching atomic A->B->A rewrites during a leader run) plus full contents
    // (its SHA-1 trailer is all zeros under `index.skipHash`, and content hashing needs no 2 s margin).
    let newest_before_idx = acc.newest_secs;
    hash_git_meta_into(&mut acc, &inp.idx_path);
    let idx_bytes = read_bounded_regular_file(&inp.idx_path, 32 * 1024 * 1024).ok()?;
    acc.newest_secs = newest_before_idx;
    acc.extend_from_slice(&fast_hash64(&idx_bytes).to_le_bytes());
    let check_settled = |acc: &StampBuf, flag: &mut bool| -> Option<()> {
        if acc.newest_secs.saturating_add(2) <= now_secs {
            Some(())
        } else {
            *flag = true;
            None
        }
    };
    check_settled(&acc, unsettled)?;
    let deadline = Instant::now() + budget.deadline;
    let seen_dirs = if scoped {
        stamp_scoped_diff_paths(
            &mut acc,
            &idx_bytes,
            &inp.wt,
            &inp.scoped_diff_paths,
            (budget, deadline),
        )?;
        HashSet::new()
    } else if scope != StampScope::IndexOnly {
        stamp_index_paths(&mut acc, &idx_bytes, &inp.wt, (scope, budget, deadline))?
    } else {
        HashSet::new()
    };
    // `TrackedWorktreePlusAttrs` (`git diff HEAD`) reads the exact same paths as `.git/index`
    // whenever `.git/index` matches `HEAD`'s tree (and deferring when staged changes exist avoids
    // missing `git rm --cached` files or deleted-dir `.gitattributes` without walking untracked dirs).
    if scope == StampScope::TrackedWorktreePlusAttrs {
        index_matches_head_tree(inp, &idx_bytes, deadline).then_some(())?;
    }
    if matches!(scope, StampScope::StagedDiff | StampScope::FullWorktreeWithUntracked) {
        check_settled(&acc, unsettled)?;
        let attrs_only = scope == StampScope::StagedDiff;
        stamp_worktree_dirs(&mut acc, inp, attrs_only, &seen_dirs, (budget, deadline))?;
    }
    check_settled(&acc, unsettled)?;
    Some(normalize_valid_stamp(fast_hash64(&acc.buf)))
}

fn is_singleflight_env_key(b: &[u8]) -> bool {
    const EXACT_KEYS: &str = "HOME XDG_CONFIG_HOME LANG LANGUAGE COLUMNS PATH TZ NO_COLOR \
        FORCE_COLOR CLICOLOR CLICOLOR_FORCE TERM COLORTERM PAGER LESS LV MORE USER LOGNAME TMPDIR TMP TEMP";
    b.starts_with(b"GIT_") || b.starts_with(b"LC_") || flag_in(b, EXACT_KEYS)
}

fn push_framed_bytes(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s);
}

fn compute_singleflight_hash(git_bin: &Path, args: &[OsString]) -> u128 {
    let mut buf = Vec::with_capacity(512);
    push_framed_bytes(&mut buf, git_bin.as_os_str().as_encoded_bytes());
    let cwd = env::current_dir().unwrap_or_default();
    push_framed_bytes(&mut buf, cwd.as_os_str().as_encoded_bytes());
    #[cfg(unix)]
    {
        unsafe extern "C" {
            static environ: *const *const libc::c_char;
        }
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(8);
        unsafe {
            let mut p = environ;
            while !p.is_null() && !(*p).is_null() {
                let raw = std::ffi::CStr::from_ptr(*p).to_bytes();
                if let Some(eq) = raw.iter().position(|&c| c == b'=')
                    && is_singleflight_env_key(&raw[..eq])
                {
                    pairs.push((&raw[..eq], &raw[eq + 1..]));
                }
                p = p.add(1);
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
                let up: Vec<u8> = k.as_encoded_bytes().iter().map(u8::to_ascii_uppercase).collect();
                is_singleflight_env_key(&up).then_some((up, v))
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
    fnv1a_128(&buf)
}

fn flight_auth_tag(
    sec: &[u8; 32],
    key: &str,
    hdr: &[u8; HDR_LEN],
    (out_b, err_b): (&[u8], &[u8]),
) -> u64 {
    let mut msg = [0u8; HDR_LEN + 24];
    msg[..HDR_LEN].copy_from_slice(hdr);
    for (i, part) in [key.as_bytes(), out_b, err_b].into_iter().enumerate() {
        let at = HDR_LEN + i * 8;
        msg[at..at + 8].copy_from_slice(&keyed_fast_hash64(sec, part).to_le_bytes());
    }
    siphash24_keyed(sec, &msg)
}

struct BoundedByteQueue {
    inner: Mutex<(VecDeque<Vec<u8>>, usize, bool, bool)>,
    cv: Condvar,
    max_bytes: usize,
}

impl BoundedByteQueue {
    fn new(max_bytes: usize) -> Self {
        let inner = Mutex::new((VecDeque::new(), 0, false, false));
        Self { inner, cv: Condvar::new(), max_bytes }
    }

    fn push(&self, chunk: Vec<u8>) -> bool {
        let Ok(mut g) = self.inner.lock() else { return false };
        while !g.3 && g.1 > 0 && g.1 + chunk.len() > self.max_bytes {
            #[cfg(unix)]
            if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
                return false;
            }
            let Ok((guard, _)) = self.cv.wait_timeout(g, Duration::from_millis(50)) else {
                return false;
            };
            g = guard;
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
        self.inner.lock().map_or(true, |g| g.3)
    }
}

#[cfg(unix)]
trait DrainSource: Read + std::os::fd::AsRawFd {}
#[cfg(unix)]
impl<T: Read + std::os::fd::AsRawFd> DrainSource for T {}
#[cfg(not(unix))]
trait DrainSource: Read {}
#[cfg(not(unix))]
impl<T: Read> DrainSource for T {}

type DrainOut = (Vec<u8>, bool);

/// Drains `src` at wire speed into `saved` (`<= cap`) while feeding `q`. With `stop_on_close`, a closed
/// reader ends the run (as `SIGPIPE` ends stock `git | head`) instead of finishing it for followers.
fn drain<R: DrainSource>(
    src_opt: Option<R>,
    q: &BoundedByteQueue,
    (cap, slot, stop_on_close): (usize, &SlotGuard, bool),
) -> DrainOut {
    let Some(mut src) = src_opt else {
        q.finish_producer();
        return (Vec::new(), false);
    };
    #[cfg(unix)]
    let fd = src.as_raw_fd();
    #[cfg(unix)]
    set_raw_fd_nonblock(fd, true);
    let (mut saved, mut unshareable, mut chunk) = (Vec::new(), false, [0u8; 32_768]);
    loop {
        #[cfg(unix)]
        if FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) != 0 {
            unshareable = true;
            saved.clear();
            break;
        }
        let n = match src.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            #[cfg(unix)]
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                unsafe { libc::poll(&mut pfd, 1, 50) };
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
                saved.clear();
                drop(slot.lock().map(|mut s| s.take()));
            }
        }
        if (q.is_reader_closed() || !q.push(chunk[..n].to_vec())) && (unshareable || stop_on_close)
        {
            unshareable = true;
            saved.clear();
            break;
        }
    }
    q.finish_producer();
    (saved, unshareable)
}

fn fwd_queue(q: &BoundedByteQueue, is_err: bool, epipe_flag: Option<&AtomicBool>) {
    let note_epipe = |e: &io::Error| {
        if e.kind() == io::ErrorKind::BrokenPipe
            && let Some(fl) = epipe_flag
        {
            fl.store(true, AtomicOrdering::Release);
        }
    };
    while let Some(c) = q.pop() {
        if let Err(e) = write_io_chunk(&c, is_err) {
            note_epipe(&e);
            q.mark_reader_closed();
            return;
        }
    }
    if let Err(e) = flush_io_stream(is_err) {
        note_epipe(&e);
    }
}

fn publish_flight(
    (sf_dir, data_path, key, _): FlightCtx<'_>,
    (t0, t1, code, opt_stamp): (u64, u64, i32, u64),
    (out_b, err_b): (&[u8], &[u8]),
) {
    if out_b.len() + err_b.len() > MAX_FLIGHT_BYTES {
        return;
    }
    let Some(secret) = cache_secret_for_file(sf_dir) else { return };
    let mut hdr = [0u8; HDR_LEN];
    hdr[0..8].copy_from_slice(b"ZGITFLT8");
    hdr[8..16].copy_from_slice(&t0.to_le_bytes());
    hdr[16..24].copy_from_slice(&t1.to_le_bytes());
    hdr[24..28].copy_from_slice(&code.to_le_bytes());
    hdr[28..32].copy_from_slice(&(out_b.len() as u32).to_le_bytes());
    hdr[32..36].copy_from_slice(&(err_b.len() as u32).to_le_bytes());
    hdr[36..44].copy_from_slice(&opt_stamp.to_le_bytes());
    let mut payload = Vec::with_capacity(HDR_LEN + 8 + out_b.len() + err_b.len());
    payload.extend_from_slice(&hdr);
    payload.extend_from_slice(&flight_auth_tag(&secret, key, &hdr, (out_b, err_b)).to_le_bytes());
    payload.extend_from_slice(out_b);
    payload.extend_from_slice(err_b);
    // The two lanes finish independently, so the one that started first must not replace the other's
    // newer flight. A start time from before a reboot can look newer, but it also completes in the future.
    let publish_lock = sf_dir.join(format!("batch_pub_{}.lock", &key[..2]));
    let Ok(publish_lock) = open_private_rw(&publish_lock, false) else { return };
    if !try_lock_bounded(&publish_lock, Duration::from_millis(50))
        || flight_times(data_path).is_some_and(|(s0, s1)| s0 > t0 && s1 <= monotonic_nanos())
    {
        return;
    }
    let _ = atomic_write_private(data_path, "flight", &payload, false);
}

fn execute_leader(
    git_bin: &Path,
    args: &[OsString],
    (ctx, pre_stamp): (FlightCtx<'_>, TimedStamp),
    guard: File,
) -> i32 {
    use std::thread::Builder;
    // Keep `SIGPIPE` ignored while leader runs; re-raise `SIGPIPE` AFTER reaping `child` and publishing `.flight`.
    #[cfg(unix)]
    let (own_pgrp, restore_tty_sigs) = (!has_any_tty(), should_restore_tty_sigs());
    #[cfg(not(unix))]
    let (own_pgrp, restore_tty_sigs) = (true, false);
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0").args(args);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    configure_child_pre_exec(&mut cmd, own_pgrp, restore_tty_sigs);
    let started_mono = monotonic_nanos();
    note_run_start(&guard, started_mono);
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
    let exit_wait = super::ChildExitWait::new(child_pid);
    #[cfg(unix)]
    if own_pgrp {
        ACTIVE_LEADER_PGID.store(child_pid, AtomicOrdering::Release);
    }
    let (slot, stdout_epipe) = (Mutex::new(Some(guard)), AtomicBool::new(false));
    let out_q = BoundedByteQueue::new(MAX_FLIGHT_BYTES + 262_144);
    let err_q = BoundedByteQueue::new(MAX_ERR + 65_536);
    let (so, se) = (child.stdout.take(), child.stderr.take());

    let outcome = std::thread::scope(|s| {
        let (oq_ref, eq_ref, slot_ref, epipe_ref) = (&out_q, &err_q, &slot, &stdout_epipe);
        let abort_spawn = |ch: &mut std::process::Child| {
            for q in [oq_ref, eq_ref] {
                q.mark_reader_closed();
                q.finish_producer();
            }
            drop(slot_ref.lock().map(|mut g| g.take()));
            let _ = ch.kill();
            let _ = ch.wait();
            #[cfg(unix)]
            ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
        };
        let f_out =
            Builder::new().spawn_scoped(s, move || fwd_queue(oq_ref, false, Some(epipe_ref)));
        let f_err = Builder::new().spawn_scoped(s, move || fwd_queue(eq_ref, true, None));
        if f_out.is_err() || f_err.is_err() {
            abort_spawn(&mut child);
            return None;
        }
        let Ok(h_err) =
            Builder::new().spawn_scoped(s, move || drain(se, eq_ref, (MAX_ERR, slot_ref, false)))
        else {
            abort_spawn(&mut child);
            return None;
        };
        let (out_b, out_exceeded) = drain(so, oq_ref, (MAX_FLIGHT_BYTES, slot_ref, true));
        // Nobody reads stdout any more, so do not wait for `git`'s next write to find that out.
        #[cfg(unix)]
        if out_exceeded && epipe_ref.load(AtomicOrdering::Acquire) {
            let _ = term_grace(&mut child, (child_pid, own_pgrp), libc::SIGPIPE, 141);
        }
        let (err_b, err_exceeded) = h_err.join().unwrap_or_default();
        #[cfg(unix)]
        let abort_for_sig = |ch: &mut std::process::Child, sig: i32| -> ! {
            // Terminate the whole process via `reraise_fatal_signal` right after reaping `git`
            // and releasing the lockfile: `f_out`/`f_err` may be blocked in kernel `write(1/2)`
            // on a full paused pipe, which would deadlock `std::thread::scope` join.
            for q in [oq_ref, eq_ref] {
                q.mark_reader_closed();
                q.finish_producer();
            }
            let _ = term_grace(ch, (child_pid, own_pgrp), sig, 128 + sig);
            ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
            drop(slot_ref.lock().map(|mut g| g.take()));
            let _ = take_forwarded_signal();
            reraise_fatal_signal(sig)
        };
        #[cfg(unix)]
        if let sig @ 1.. = FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) {
            abort_for_sig(&mut child, sig);
        }
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) => {
                    #[cfg(unix)]
                    if let sig @ 1.. = FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) {
                        abort_for_sig(&mut child, sig);
                    }
                    #[cfg(unix)]
                    exit_wait.wait_ms(250);
                    #[cfg(all(windows, target_pointer_width = "64"))]
                    unsafe {
                        use std::os::windows::io::AsRawHandle;
                        unsafe extern "system" {
                            fn WaitForSingleObject(h: *mut std::ffi::c_void, ms: u32) -> u32;
                        }
                        let _ = WaitForSingleObject(child.as_raw_handle() as _, 250);
                    }
                    #[cfg(not(any(unix, all(windows, target_pointer_width = "64"))))]
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => break Err(e),
            }
        };
        #[cfg(unix)]
        ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
        #[cfg(unix)]
        if let sig @ 1.. = FORWARDED_SIGNAL.load(AtomicOrdering::Acquire) {
            for q in [oq_ref, eq_ref] {
                q.mark_reader_closed();
                q.finish_producer();
            }
            drop(slot_ref.lock().map(|mut g| g.take()));
            let _ = take_forwarded_signal();
            reraise_fatal_signal(sig);
        }
        let completed_mono = monotonic_nanos();
        if let Ok(ref st) = status
            && let Some(code) = st.code()
            && !out_exceeded
            && !err_exceeded
        {
            // Exit codes above 1 are errors, which may be transient, so only waiting followers share them.
            // If stamping took at least half as long as `git` itself, sequential replay cannot save
            // meaningful wall-clock time: skip the post-stamp walk and cool down stamping for 30s.
            // If a fast-tier stamp failed structurally on a slow (`>= 40 ms`) run, publish `0` instead
            // of the cooldown sentinel so the next call immediately upgrades to the slow tier.
            let git_run_ns = completed_mono.saturating_sub(started_mono);
            let unprofitable = pre_stamp.elapsed_ns.saturating_mul(2) >= git_run_ns;
            let upgrade_tier = ctx.3.stamp_scope.is_some()
                && pre_stamp.last_run_ns < SLOW_TIER_THRESHOLD_NANOS
                && git_run_ns >= SLOW_TIER_THRESHOLD_NANOS;
            let post_run_ns = git_run_ns.max(pre_stamp.last_run_ns);
            let fresh_cooldown = encode_cooldown_stamp(
                (completed_mono / 1_000_000).saturating_add(UNSUPPORTED_STAMP_COOLDOWN_MS),
            );
            let pub_stamp = match pre_stamp.outcome {
                StampOutcome::Valid(_) if unprofitable => fresh_cooldown,
                StampOutcome::Valid(pre)
                    if code <= 1
                        && compute_full_state_stamp(ctx.3, post_run_ns)
                            == StampOutcome::Valid(pre) =>
                {
                    pre
                }
                StampOutcome::Unsupported if upgrade_tier => 0,
                StampOutcome::Unsupported => {
                    pre_stamp.cooldown_until_ms.map_or(fresh_cooldown, encode_cooldown_stamp)
                }
                _ => 0,
            };
            let run = (started_mono, completed_mono, code, pub_stamp);
            publish_flight(ctx, run, (&out_b, &err_b));
        }
        drop(slot_ref.lock().map(|mut g| g.take()));
        // Prune after publishing (so the cap counts this flight) and after releasing followers.
        if (completed_mono & 0x1f00) == 0 || out_b.len() + err_b.len() >= 256 * 1024 {
            prune_stale_flights(ctx.0);
        }
        #[cfg(unix)]
        restore_supervisor_signal_handlers();
        Some(status)
    });
    #[cfg(unix)]
    if stdout_epipe.load(AtomicOrdering::Acquire) {
        reraise_fatal_signal(libc::SIGPIPE);
    }
    match outcome {
        Some(Ok(st)) => propagate_exit_status(st),
        Some(Err(_)) => 1,
        None => run_git_supervised(git_bin, args, None),
    }
}

/// Records in the lock file when its holder's run started (`0` = about to start).
fn note_run_start(lock_file: &File, started_mono: u64) {
    let _ = write_all_at_file(lock_file, &started_mono.to_le_bytes(), 0);
}

/// See `note_run_start`. `None` means the first holder has not written yet, so its run is still ahead. A
/// stale value only costs a missed chance to share.
fn read_run_start(lock_file: &File) -> Option<u64> {
    let mut raw = [0u8; 8];
    read_exact_at_file(lock_file, &mut raw, 0).ok()?;
    Some(u64::from_le_bytes(raw))
}

/// When this command's last published run started and completed. Unauthenticated, so use it only for
/// timing and publish order.
fn flight_times(data_path: &Path) -> Option<(u64, u64)> {
    let mut head = [0u8; 24];
    open_private_ro(data_path)?.read_exact(&mut head).ok()?;
    let (t0, t1) = (le_u64(&head, 8), le_u64(&head, 16));
    (head.starts_with(b"ZGITFLT8") && t0 <= t1).then_some((t0, t1))
}

fn last_flight_run_ns(data_path: &Path) -> u64 {
    flight_times(data_path).map_or(0, |(t0, t1)| t1.saturating_sub(t0))
}

/// Loads a flight this caller may replay: a run that started after `arrival`, or one that finished within
/// `SEQ_REUSE_NANOS` whose repo stamp still holds. `stamp` caches the current stamp across calls.
fn read_flight(
    (sf_dir, data_path, key, inputs): FlightCtx<'_>,
    arrival: u64,
    stamp: &OnceCell<TimedStamp>,
) -> Option<(i32, Vec<u8>, usize)> {
    let mut file = open_private_ro(data_path)?;
    let mut head = [0u8; HDR_LEN + 8];
    file.read_exact(&mut head).ok()?;
    (&head[0..8] == b"ZGITFLT8").then_some(())?;
    let hdr: [u8; HDR_LEN] = head[..HDR_LEN].try_into().ok()?;
    let (started_mono, completed_mono, opt_stamp, now) =
        (le_u64(&hdr, 8), le_u64(&hdr, 16), le_u64(&hdr, 36), monotonic_nanos());
    if completed_mono < started_mono || completed_mono > now {
        return None;
    }
    let last_run_ns = completed_mono.saturating_sub(started_mono);
    // Herlihy-Wing linearizability: a run inside `[arrival, now]` is valid whatever changed around it.
    let ran_after_arrival = started_mono >= arrival;
    if !ran_after_arrival {
        if let Some(until_ms) = decode_cooldown_until_ms(opt_stamp) {
            let now_ms = now / 1_000_000;
            if now_ms < until_ms && until_ms - now_ms <= UNSUPPORTED_STAMP_COOLDOWN_MS {
                let _ = stamp.set(TimedStamp {
                    outcome: StampOutcome::Unsupported,
                    elapsed_ns: 0,
                    last_run_ns,
                    cooldown_until_ms: Some(until_ms),
                });
            }
            return None;
        }
        if !is_valid_stamp(opt_stamp) || now - completed_mono > SEQ_REUSE_NANOS {
            return None;
        }
    }
    let (code, out_len, err_len) =
        (le_i32(&hdr, 24), le_u32(&hdr, 28) as usize, le_u32(&hdr, 32) as usize);
    let body_len = out_len.checked_add(err_len).filter(|&l| l <= MAX_FLIGHT_BYTES)?;
    let mut body = Vec::with_capacity(body_len);
    file.take((body_len + 1) as u64).read_to_end(&mut body).ok()?;
    (body.len() == body_len).then_some(())?;
    let sec = cache_secret_for_file(sf_dir)?;
    let streams = body.split_at(out_len);
    (flight_auth_tag(&sec, key, &hdr, streams) == le_u64(&head, HDR_LEN)).then_some(())?;
    let current =
        || stamp.get_or_init(|| compute_full_state_stamp_timed(inputs, last_run_ns)).outcome;
    (ran_after_arrival || current() == StampOutcome::Valid(opt_stamp))
        .then_some((code, body, out_len))
}

fn prune_stale_flights(dir: &Path) {
    use std::time::SystemTime;
    const MAX_SF_DIR_BYTES: u64 = 64 * 1024 * 1024;
    let Ok(prune_lock) = open_private_rw(&dir.join(".prune.lock"), false) else { return };
    // A short wait, so in a burst of large flights the last publisher still counts all of them.
    if !try_lock_bounded(&prune_lock, Duration::from_millis(50)) {
        return;
    }
    let now = SystemTime::now();
    let cutoff = now.checked_sub(Duration::from_secs(30)).unwrap_or(SystemTime::UNIX_EPOCH);
    let Ok(rd) = fs::read_dir(dir) else { return };
    let (mut kept, mut total_bytes) = (Vec::new(), 0u64);
    for ent in rd.flatten() {
        let nb = ent.file_name();
        let b = nb.as_encoded_bytes();
        let is_flight = b.ends_with(b".flight");
        if !is_flight && !contains_subslice(b, b".tmp.") && !contains_subslice(b, b".retire.") {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if mtime < cutoff {
            let _ = fs::remove_file(ent.path());
        } else if is_flight {
            total_bytes = total_bytes.saturating_add(meta.len());
            kept.push((mtime, meta.len(), ent.path()));
        }
    }
    if total_bytes > MAX_SF_DIR_BYTES {
        // Oldest first, however recent: readers that already opened a file keep it after `unlink`.
        kept.sort_by_key(|(mt, _, _)| *mt);
        for (_, len, p) in kept {
            if total_bytes <= MAX_SF_DIR_BYTES {
                break;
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
            return (ts.tv_sec.max(0) as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec.max(0) as u64);
        }
    }
    let ep = std::time::UNIX_EPOCH;
    std::time::SystemTime::now().duration_since(ep).map_or(0, |d| d.as_nanos() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_paginate_flag_ignores_subcommand_patch_flag() {
        let to_args = |xs: &[&str]| -> Vec<OsString> { xs.iter().map(OsString::from).collect() };
        let is_global_paged = |xs: &[&str]| {
            let args = to_args(xs);
            let end = scan_sf_globals(&args, None, false).unwrap_or(args.len());
            args[..end]
                .iter()
                .map(|a| a.as_encoded_bytes())
                .any(|b| matches!(b, b"-p" | b"--paginate"))
        };
        assert!(is_global_paged(&["-p", "diff"]));
        assert!(is_global_paged(&["--paginate", "status"]));
        assert!(!is_global_paged(&["diff", "-p"]));
        assert!(!is_global_paged(&["grep", "-p", "needle"]));
        assert!(!is_global_paged(&["-C", ".", "diff", "-p", "--", "f.txt"]));
        assert!(EXTERNAL_GIT_REPO_OVERRIDE_ENVS.contains(&"GIT_GRAFT_FILE"));
        assert!(EXTERNAL_GIT_REPO_OVERRIDE_ENVS.contains(&"GIT_REPLACE_REF_BASE"));
        assert!(EXTERNAL_GIT_REPO_OVERRIDE_ENVS.contains(&"GIT_SHALLOW_FILE"));
        assert!(EXTERNAL_GIT_REPO_OVERRIDE_ENVS.contains(&"GIT_OBJECT_DIRECTORY"));
        assert!(!EXTERNAL_GIT_REPO_OVERRIDE_ENVS.contains(&"GIT_INDEX_FILE"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_git_meta_and_refs_track_target_edits() {
        use std::os::unix::fs::symlink;
        let suffix = format!("sf-symlink-test-{}", std::process::id());
        let base = crate::sys::cache_root_dir()
            .map(|d| d.join(&suffix))
            .filter(|p| {
                let _ = fs::remove_dir_all(p);
                fs::create_dir_all(p).is_ok()
            })
            .unwrap_or_else(|| {
                let fallback = env::var_os("TMPDIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
                let p = fallback.join(&suffix);
                let _ = fs::remove_dir_all(&p);
                fs::create_dir_all(&p).unwrap();
                p
            });
        fs::create_dir_all(base.join("ext/remotes/origin")).unwrap();
        fs::create_dir_all(base.join("refs")).unwrap();

        let target_attrs = base.join("ext/attrs");
        fs::write(&target_attrs, b"").unwrap();
        let link_attrs = base.join("info_attributes");
        symlink(&target_attrs, &link_attrs).unwrap();

        let mut a1 = StampBuf::default();
        assert!(hash_git_meta_into(&mut a1, &link_attrs));
        fs::write(&target_attrs, b"*.txt -diff\n").unwrap();
        let mut a2 = StampBuf::default();
        assert!(hash_git_meta_into(&mut a2, &link_attrs));
        assert_ne!(a1.buf, a2.buf, "editing symlinked git metadata target must alter stamp");
        assert!(a2.newest_secs > 0, "followed target change time must be recorded");

        // Symlinked ref directory (`git-new-workdir` layout) + cycle budget guard.
        let main_ref = base.join("ext/remotes/origin/main");
        fs::write(&main_ref, b"1111111111111111111111111111111111111111\n").unwrap();
        symlink(base.join("ext/remotes"), base.join("refs/remotes")).unwrap();
        let mut r1 = StampBuf::default();
        let mut rem1 = 256usize;
        assert!(hash_loose_refs_bounded(&mut r1, &base.join("refs"), &mut rem1).is_some());
        fs::write(&main_ref, b"2222222222222222222222222222222222222222\n").unwrap();
        let mut r2 = StampBuf::default();
        let mut rem2 = 256usize;
        assert!(hash_loose_refs_bounded(&mut r2, &base.join("refs"), &mut rem2).is_some());
        assert_ne!(r1.buf, r2.buf, "updating ref inside symlinked refs/ subdir must alter stamp");

        symlink(base.join("refs"), base.join("ext/remotes/loop")).unwrap();
        let mut r_loop = StampBuf::default();
        let mut rem_loop = 16usize;
        assert!(hash_loose_refs_bounded(&mut r_loop, &base.join("refs"), &mut rem_loop).is_none());

        let _ = fs::remove_dir_all(&base);
    }
}
