//! Linearizable (`ZGITFLT8`) diff, status, `ls-files` & `grep` singleflight coalescer. Callers share
//! runs that started after they arrived; older runs need an unchanged full repo stamp.

use std::{
    cell::OnceCell,
    collections::{HashSet, VecDeque},
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Seek as _, Write as _},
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
    index::{RepoContext, push_system_config_paths},
    odb::GitOdb,
    plumbing::{flag_in, has_any_prefix},
    sys::{
        LockTry, atomic_write_private, cache_root_dir, contains_subslice, create_private_dir_all,
        le_i32, le_u32, le_u64, open_nonblocking_ro, open_private_ro, open_private_rw,
        read_bounded_regular_file, try_lock_bounded, try_lock_exclusive_status,
        try_lock_shared_status,
    },
};

use super::{
    arm_process_orphan_guard, configure_child_pre_exec, direct_exec_git, is_already_orphaned,
    propagate_exit_status, reset_sigpipe_default, run_git_supervised, scrub_internal_zgit_env,
    stdout_and_stderr_share_target,
};

#[cfg(unix)]
use super::{
    ACTIVE_LEADER_PGID, FORWARDED_SIGNAL, flush_patient, has_any_tty, has_stdio_tty,
    install_supervisor_signal_handlers, reraise_fatal_signal, set_raw_fd_nonblock,
    should_restore_tty_sigs, signal_is_ignored, stdout_is_pipe_or_socket, take_forwarded_signal,
    term_grace, write_all_patient,
};

const MAX_FLIGHT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERR: usize = 256 * 1024;
const MAX_CONFIG: usize = 262_144;
const MAX_ATTRS: usize = 65_536;

/// How long an unchanged-repo flight may serve callers that arrived after it started.
const SEQ_REUSE_NANOS: u64 = 5_000_000_000;
/// Cooldown during which a structurally over-budget repo skips re-walking the worktree on solo calls.
const UNSUPPORTED_STAMP_COOLDOWN_NANOS: u64 = 30_000_000_000;
/// Stored in `opt_stamp` when stamping failed structurally (budget/cap/config), never for `< 2s` edits.
const STAMP_UNSUPPORTED_SENTINEL: u64 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StampOutcome {
    Valid(u64),
    Unsettled,
    Unsupported,
}
/// How long a follower waits for the running leader before running `git` itself.
const FOLLOWER_WAIT: Duration = Duration::from_secs(60);
/// Wall-clock cap on stamping the worktree. Past it, running `git` again is cheaper than stamping.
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
        let paged = args
            .iter()
            .map(|a| a.as_encoded_bytes())
            .take_while(|&b| b != b"--")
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
    let mut stamp: OnceCell<(StampOutcome, u64)> = OnceCell::new();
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
                let pre_stamp = *stamp.get_or_init(|| compute_full_state_stamp_timed(&inputs));
                // Without a stamp only callers that arrive before `started_mono` can share this run. The
                // second lane means a burst is under way, so give siblings ~3% of the last run (0.25 to
                // 4 ms) to arrive. A first-lane caller may be alone, so it never waits.
                if second_lane && !matches!(pre_stamp.0, StampOutcome::Valid(_)) {
                    let last_run = flight_times(&data_path).map_or(0, |(t0, t1)| t1 - t0);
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
                    stamp.get_or_init(|| compute_full_state_stamp_timed(&inputs)).0,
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
            return fnv1a_128(&b) as u64;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            let sysctl = |name: &std::ffi::CStr, out: *mut libc::c_void, len: &mut usize| {
                libc::sysctlbyname(name.as_ptr(), out, len, std::ptr::null_mut(), 0) == 0
            };
            let (mut buf, mut len) = ([0u8; 64], 64usize);
            if sysctl(c"kern.bootsessionuuid", buf.as_mut_ptr().cast(), &mut len) && len > 0 {
                return fnv1a_128(&buf[..len.min(64)]) as u64;
            }
            let (mut tv, mut tv_len) =
                (std::mem::zeroed::<libc::timeval>(), size_of::<libc::timeval>());
            if sysctl(c"kern.boottime", std::ptr::from_mut(&mut tv).cast(), &mut tv_len) {
                let mut raw = [0u8; 16];
                raw[..8].copy_from_slice(&tv.tv_sec.to_le_bytes());
                raw[8..].copy_from_slice(&i64::from(tv.tv_usec).to_le_bytes());
                return fnv1a_128(&raw) as u64;
            }
        }
        #[cfg(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        unsafe {
            let mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
            let (mut tv, mut len) =
                (std::mem::zeroed::<libc::timeval>(), size_of::<libc::timeval>());
            let out = std::ptr::from_mut(&mut tv).cast();
            if libc::sysctl(mib.as_ptr(), 2, out, &mut len, std::ptr::null_mut(), 0) == 0 {
                // The field widths differ between the BSDs, so hash their decimal form.
                return fnv1a_128(format!("{}.{}", tv.tv_sec, tv.tv_usec).as_bytes()) as u64;
            }
        }
        0
    })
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
    /// `diff --cached`: the index plus the worktree's `.gitattributes`.
    StagedDiff,
    TrackedWorktreeOnly,
    FullWorktreeWithUntracked,
}

impl StampScope {
    /// Indexes with more entries than this cost more to stamp than the shared run saves.
    fn max_index_entries(self) -> usize {
        match self {
            Self::IndexOnly => usize::MAX,
            Self::StagedDiff => 65_536,
            Self::TrackedWorktreeOnly | Self::FullWorktreeWithUntracked => 2_048,
        }
    }
}

/// The scope of commands whose every input `compute_full_state_stamp` covers. All others (unstaged
/// `diff`, `grep`, `-c` overrides, ...) share only runs that started after they arrived.
fn stamp_scope(args: &[OsString], wt: &Path) -> Option<StampScope> {
    use StampScope::{FullWorktreeWithUntracked, IndexOnly, StagedDiff, TrackedWorktreeOnly};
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
        --src-prefix= --dst-prefix= --ws-error-highlight= --ignore-submodules";
    let idx = scan_sf_globals(args, None, true)?;
    let globals_ok = args[..idx]
        .iter()
        .map(|a| a.as_encoded_bytes())
        .all(|b| !b.starts_with(b"-") || b.starts_with(b"-C") || flag_in(b, GLOBALS));
    globals_ok.then_some(())?;
    let mut flags = args.get(idx + 1..)?.iter().map(|a| a.as_encoded_bytes());
    match args[idx].as_encoded_bytes() {
        b"status" => flags.try_fold(FullWorktreeWithUntracked, |scope, b| {
            if flag_in(b, NO_UNTRACKED) {
                Some(TrackedWorktreeOnly)
            } else if flag_in(b, UNTRACKED) {
                Some(FullWorktreeWithUntracked)
            } else {
                let known = flag_in(b, STATUS)
                    || b.starts_with(b"--find-renames=")
                    || (b.starts_with(b"--ignore-submodules=") && !wt.join(".gitmodules").exists());
                known.then_some(scope)
            }
        }),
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
            (!untracked || excludes).then_some(scope)
        }
        // Revisions are left out (reflog, date, and ambiguous-name lookups read more than the stamp
        // covers), while pathspecs after `--` only narrow the output.
        b"diff" => {
            let mut staged = false;
            for b in flags.take_while(|&b| b != b"--") {
                let is_staged = flag_in(b, "--cached --staged");
                staged |= is_staged;
                (is_staged || flag_in(b, DIFF) || has_any_prefix(b, DIFF_PREFIXES)).then_some(())?;
            }
            staged.then_some(StagedDiff)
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
    let (dir, rel) = in_home.map_or((base, val), |rest| (home, rest));
    let plain = !rel.is_empty() && !has_any_prefix(rel, "~ %( :(");
    (plain && (in_home.is_none() || !rel.starts_with(b"/"))).then_some(())?;
    Some(dir.join(crate::sys::path_from_os_bytes(rel)?))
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
    let staged_diff = inp.stamp_scope == Some(StampScope::StagedDiff);
    match (section, sub.is_some(), key) {
        (b"include" | b"includeif", _, b"path") | (b"core", false, b"worktree") => None,
        (b"core", false, b"fsmonitor") => {
            let v = val?.to_ascii_lowercase();
            (v.is_empty() || flag_in(&v, "false 0 no off")).then_some(())
        }
        (b"core", false, b"excludesfile" | b"attributesfile") if !val?.is_empty() => {
            let named = resolve_config_path(&inp.wt, home, val?)?;
            push_framed_bytes(&mut acc.buf, &read_or_empty(&named, MAX_CONFIG)?);
            Some(())
        }
        (b"diff", false, b"orderfile") => val?.is_empty().then_some(()),
        (b"diff", false, b"external") | (b"diff", true, b"textconv" | b"command")
            if staged_diff =>
        {
            val?.is_empty().then_some(())
        }
        (b"diff", false, b"submodule") if staged_diff => (val? == b"short").then_some(()),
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

/// Returns whether `p` exists.
fn hash_meta_full_into(acc: &mut StampBuf, p: &Path) -> bool {
    let Ok(cm) = fs::symlink_metadata(p) else {
        acc.push(0);
        return false;
    };
    acc.push(1);
    acc.note_change_time(&cm);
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
    if let Some(ns) = mtime_nanos(&cm) {
        acc.extend_from_slice(&ns.to_le_bytes());
    }
    true
}

fn hash_small_file_contents_into(acc: &mut StampBuf, p: &Path, cap: usize) {
    let newest_before = acc.newest_secs;
    if hash_meta_full_into(acc, p)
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
    let (mut q, mut files, mut dirs) =
        (VecDeque::from([refs_root.to_path_buf()]), Vec::new(), 0usize);
    while let Some(dir) = q.pop_front() {
        dirs += 1;
        (dirs <= 128).then_some(())?;
        for ent in fs::read_dir(&dir).ok()?.flatten() {
            if ent.file_type().ok()?.is_dir() {
                q.push_back(ent.path());
            } else {
                *rem = rem.checked_sub(1)?;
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
    Some(())
}

/// Root directories (`target`, `node_modules`, ...) that the root `.gitignore` names literally, so
/// `git` never reports untracked files below them. Any `!` rule turns this off.
fn root_ignored_names(wt_root: &Path) -> HashSet<Vec<u8>> {
    let p = wt_root.join(".gitignore");
    // `git` does not follow a symlinked `.gitignore`.
    let is_file = fs::symlink_metadata(&p).is_ok_and(|m| m.is_file());
    let rules = is_file.then(|| read_bounded_regular_file(&p, MAX_ATTRS).ok()).flatten();
    let rules = rules.unwrap_or_default();
    let lines = || rules.split(|&b| b == b'\n');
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

/// Drops from `ignored` the directories that `HEAD` still tracks. After `git rm -r --cached`, their
/// `.gitattributes` still shape `diff --cached`, though neither the index nor `status` mentions them.
fn keep_untracked_in_head(
    inp: &RepoStampInputs,
    mut ignored: HashSet<Vec<u8>>,
) -> Option<HashSet<Vec<u8>>> {
    ignored.retain(|name| {
        !name.is_empty()
            && crate::sys::path_from_os_bytes(name).is_some_and(|p| inp.wt.join(p).is_dir())
    });
    if ignored.is_empty() {
        return Some(ignored);
    }
    let cwd = [inp.wt.clone().into_os_string()];
    let repo =
        RepoContext::resolve_refs_only(&inp.git_bin, &[], &cwd, None, &ConfigFacts::default())?;
    // Replacement refs could swap in a different `HEAD` tree than the one read here.
    let replaced = repo.cfg.index_off || inp.canon_common.join("refs/replace").exists();
    (!replaced && !repo.cfg.passthrough_only).then_some(())?;
    let odb = GitOdb::open_fast(&inp.canon_common)?;
    let tree = odb.read_tree_oid_fast(&repo.head_oid?)?;
    let mut untracked = HashSet::with_capacity(ignored.len());
    for name in ignored {
        if odb.lookup_tree_path_entry(&tree, &[name.as_slice()], false)?.is_none() {
            untracked.insert(name);
        }
    }
    Some(untracked)
}

/// Walks the worktree outside root-ignored directories. Stamps every directory that can hold untracked
/// files (its times change when entries appear or vanish) and every ignore file, or with `attrs_only`
/// just each directory's `.gitattributes`.
fn stamp_worktree_dirs(
    acc: &mut StampBuf,
    inp: &RepoStampInputs,
    attrs_only: bool,
    deadline: Instant,
) -> Option<()> {
    let in_budget = || (Instant::now() < deadline).then_some(());
    let wt_root = inp.wt.as_path();
    let mut ignored = root_ignored_names(wt_root);
    if attrs_only {
        ignored = keep_untracked_in_head(inp, ignored)?;
    }
    let (mut q, mut dirs, mut rule_files, mut entries) =
        (VecDeque::from([wt_root.to_path_buf()]), Vec::new(), Vec::new(), 0usize);
    while let Some(dir) = q.pop_front() {
        (dirs.len() < 512).then_some(())?;
        for ent in fs::read_dir(&dir).ok()?.flatten() {
            let name = ent.file_name();
            if name.as_encoded_bytes() == b".git" {
                continue;
            }
            entries += 1;
            (entries <= 16_384).then_some(())?;
            in_budget()?;
            let kind = ent.file_type().ok()?;
            if kind.is_dir() {
                if dir != wt_root || !ignored.contains(name.as_encoded_bytes()) {
                    q.push_back(ent.path());
                }
            } else if attrs_only {
                // `git` would read attributes through a link that replaced a directory `HEAD` tracks.
                (!kind.is_symlink() || !ent.path().is_dir()).then_some(())?;
            } else if flag_in(name.as_encoded_bytes(), ".gitignore .gitattributes") {
                rule_files.push(ent.path());
            }
        }
        dirs.push(dir);
    }
    if attrs_only {
        // Probed by name, not matched in the listing, as names may be case-insensitive.
        let attrs = dirs.drain(..).map(|dir| dir.join(".gitattributes"));
        rule_files.extend(attrs.filter(|p| fs::symlink_metadata(p).is_ok()));
    }
    dirs.sort();
    rule_files.sort();
    for (paths, is_dir) in [(dirs, true), (rule_files, false)] {
        for p in paths {
            in_budget()?;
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
/// worktree scopes, and every such directory's `.gitattributes`, tracked or not.
fn stamp_index_paths(
    acc: &mut StampBuf,
    idx_bytes: &[u8],
    wt: &Path,
    (scope, deadline): (StampScope, Instant),
) -> Option<()> {
    let reads_files = scope != StampScope::StagedDiff;
    let (max_entries, max_dirs) =
        (scope.max_index_entries(), if reads_files { 256 } else { 1_024 });
    let stamp_dir = |acc: &mut StampBuf, dir: &Path| {
        if reads_files {
            hash_meta_full_into(acc, dir);
        }
        hash_small_file_contents_into(acc, &dir.join(".gitattributes"), MAX_ATTRS);
    };
    stamp_dir(acc, wt);
    let (mut seen_dirs, mut last_parent) = (HashSet::<Vec<u8>>::with_capacity(64), Vec::new());
    let aborted =
        crate::index::scan_dircache_bytes(idx_bytes, max_entries, |rel_b, mode, _, _, _| {
            if reads_files {
                if (mode & 0o170000) == 0o160000 || Instant::now() >= deadline {
                    return true;
                }
                let Some(rel_p) = crate::sys::path_from_os_bytes(rel_b) else { return true };
                let joined = wt.join(rel_p);
                let name = rel_b.rsplit(|&b| b == b'/').next().unwrap_or(rel_b);
                if flag_in(name, ".gitignore .gitattributes") {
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
                if seen_dirs.len() >= max_dirs || Instant::now() >= deadline {
                    return true;
                }
                seen_dirs.insert(parent_b.to_vec());
                stamp_dir(acc, &wt.join(dir_p));
            }
            false
        })?;
    (!aborted).then_some(())
}

struct RepoStampInputs {
    git_bin: PathBuf,
    canon_gd: PathBuf,
    canon_common: PathBuf,
    wt: PathBuf,
    idx_path: PathBuf,
    /// `None` when the command reads something the stamp does not cover.
    stamp_scope: Option<StampScope>,
}

/// Cheap repo identity (no index read, no worktree scan) plus the full stamp's inputs.
fn repo_scope_hash(git_bin: &Path, args: &[OsString]) -> Option<(u64, RepoStampInputs)> {
    if ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"].iter().any(|k| env::var_os(k).is_some()) {
        return None;
    }
    let orig_cwd = env::current_dir().ok()?;
    let mut cur = orig_cwd.clone();
    scan_sf_globals(args, Some(&mut cur), true)?;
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
        if !cur.pop() {
            return None;
        }
    };

    let canon_gd = fs::canonicalize(&git_dir).unwrap_or(git_dir);
    let canon_common = read_bounded_regular_file(&canon_gd.join("commondir"), 4096)
        .ok()
        .and_then(|raw| {
            let s = std::str::from_utf8(raw.trim_ascii_end()).ok().filter(|s| !s.is_empty())?;
            let joined =
                if Path::new(s).is_absolute() { PathBuf::from(s) } else { canon_gd.join(s) };
            Some(fs::canonicalize(&joined).unwrap_or(joined))
        })
        .unwrap_or_else(|| canon_gd.clone());

    // `core.worktree` moves the worktree away from the directory found above.
    for cfg in [canon_common.join("config"), canon_gd.join("config.worktree")] {
        parse_git_config(&read_or_empty(&cfg, MAX_CONFIG)?, |(section, sub, key, _)| {
            (section != b"core" || sub.is_some() || key != b"worktree").then_some(())
        })?;
    }

    let mut id = Vec::with_capacity(512);
    id.extend_from_slice(&boot_session_nonce().to_le_bytes());
    for p in [&canon_gd, &canon_common, &cur, &start_dir] {
        push_framed_bytes(&mut id, p.as_os_str().as_encoded_bytes());
    }
    #[cfg(unix)]
    if let Ok(m) = fs::metadata(&canon_gd) {
        use std::os::unix::fs::MetadataExt;
        id.extend_from_slice(&m.dev().to_le_bytes());
        id.extend_from_slice(&m.ino().to_le_bytes());
    }
    let idx_path = env::var_os("GIT_INDEX_FILE")
        .filter(|v| !v.is_empty())
        .map(|os| if Path::new(&os).is_absolute() { PathBuf::from(os) } else { orig_cwd.join(os) })
        .unwrap_or_else(|| canon_gd.join("index"));
    let stamp_scope = stamp_scope(args, &cur);
    let git_bin = git_bin.to_path_buf();
    let inputs =
        RepoStampInputs { git_bin, canon_gd, canon_common, wt: cur, idx_path, stamp_scope };
    Some((fnv1a_128(&id) as u64, inputs))
}

fn compute_full_state_stamp_timed(inp: &RepoStampInputs) -> (StampOutcome, u64) {
    let t0 = Instant::now();
    let out = compute_full_state_stamp(inp);
    (out, t0.elapsed().as_nanos() as u64)
}

/// Non-zero stamp (`>= 2`) of everything a stampable command reads: config, `HEAD`, refs, index, ignore
/// rules, and (when needed) the bounded worktree. Distinguishes `< 2s` unsettled edits from structural
/// budget/config rejections so oversized repos skip futile re-walks during cooldown.
fn compute_full_state_stamp(inp: &RepoStampInputs) -> StampOutcome {
    let mut unsettled = false;
    match compute_full_state_stamp_inner(inp, &mut unsettled) {
        Some(v) => StampOutcome::Valid(v),
        None if unsettled => StampOutcome::Unsettled,
        None => StampOutcome::Unsupported,
    }
}

fn compute_full_state_stamp_inner(inp: &RepoStampInputs, unsettled: &mut bool) -> Option<u64> {
    const MID_OPERATION: &str = "MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD BISECT_LOG BISECT_START \
        rebase-merge rebase-apply sequencer";
    const SYSTEM_CONFIGS: &str = "/etc/gitconfig /usr/local/etc/gitconfig \
        /opt/homebrew/etc/gitconfig /home/linuxbrew/.linuxbrew/etc/gitconfig";
    const COMMON_FILES: &str = "packed-refs reftable/tables.list info/attributes info/grafts \
        shallow logs/refs/stash objects/pack";
    let scope = inp.stamp_scope?;
    // The 12-byte header rules out large repos in microseconds, before any other file is read.
    let mut idx_hdr = [0u8; 12];
    open_nonblocking_ro(&inp.idx_path).ok()?.read_exact(&mut idx_hdr).ok()?;
    let entries = u32::from_be_bytes(idx_hdr[8..].try_into().ok()?) as usize;
    (idx_hdr.starts_with(b"DIRC") && entries <= scope.max_index_entries()).then_some(())?;
    let now_secs = std::time::UNIX_EPOCH.elapsed().ok()?.as_secs();
    let (gd, common) = (&inp.canon_gd, &inp.canon_common);
    if MID_OPERATION.split_ascii_whitespace().any(|f| fs::symlink_metadata(gd.join(f)).is_ok()) {
        return None;
    }

    let mut acc = StampBuf::default();
    let home = crate::sys::user_home_dir()?;
    let xdg = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map_or_else(|| home.join(".config"), PathBuf::from)
        .join("git");
    let mut system: Vec<PathBuf> =
        SYSTEM_CONFIGS.split_ascii_whitespace().map(PathBuf::from).collect();
    // `git` built with its own prefix (Nix, pkgsrc, Git for Windows) reads that prefix's `etc`.
    push_system_config_paths(&inp.git_bin, &mut system);
    if let Ok(real_bin) = fs::canonicalize(&inp.git_bin) {
        push_system_config_paths(&real_bin, &mut system);
    }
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
    let mut ref_budget = 256usize;
    hash_loose_refs_bounded(&mut acc, &common.join("refs"), &mut ref_budget)?;
    if common != gd {
        hash_loose_refs_bounded(&mut acc, &gd.join("refs"), &mut ref_budget)?;
        hash_meta_full_into(&mut acc, &gd.join("info/attributes"));
    }
    for rel in COMMON_FILES.split_ascii_whitespace() {
        hash_meta_full_into(&mut acc, &common.join(rel));
    }
    // Hash the whole index: its SHA-1 trailer is all zeros under `index.skipHash`.
    let idx_bytes = read_bounded_regular_file(&inp.idx_path, 32 * 1024 * 1024).ok()?;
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
    let deadline = Instant::now() + WORKTREE_STAMP_BUDGET;
    if scope != StampScope::IndexOnly {
        stamp_index_paths(&mut acc, &idx_bytes, &inp.wt, (scope, deadline))?;
    }
    if matches!(scope, StampScope::StagedDiff | StampScope::FullWorktreeWithUntracked) {
        check_settled(&acc, unsettled)?;
        stamp_worktree_dirs(&mut acc, inp, scope == StampScope::StagedDiff, deadline)?;
    }
    check_settled(&acc, unsettled)?;
    Some(fast_hash64(&acc.buf).max(2))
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
    (ctx, (pre_stamp, pre_stamp_ns)): (FlightCtx<'_>, (StampOutcome, u64)),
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
        if let sig @ 1.. = take_forwarded_signal() {
            let _ = term_grace(&mut child, (child_pid, own_pgrp), sig, 128 + sig);
            ACTIVE_LEADER_PGID.store(0, AtomicOrdering::Release);
            drop(slot_ref.lock().map(|mut g| g.take()));
            return Some((Err(io::Error::other("signaled")), sig));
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
        if let Ok(ref st) = status
            && let Some(code) = st.code()
            && !out_exceeded
            && !err_exceeded
        {
            // Exit codes above 1 are errors, which may be transient, so only waiting followers share them.
            // If stamping took at least half as long as `git` itself, sequential replay cannot save
            // meaningful wall-clock time: skip the post-stamp walk and cool down stamping for 30s.
            let git_run_ns = completed_mono.saturating_sub(started_mono);
            let unprofitable = pre_stamp_ns.saturating_mul(2) >= git_run_ns;
            let pub_stamp = match pre_stamp {
                StampOutcome::Valid(_) if unprofitable => STAMP_UNSUPPORTED_SENTINEL,
                StampOutcome::Valid(pre)
                    if code <= 1 && compute_full_state_stamp(ctx.3) == StampOutcome::Valid(pre) =>
                {
                    pre
                }
                StampOutcome::Unsupported => STAMP_UNSUPPORTED_SENTINEL,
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
        Some((status, 0))
    });
    #[cfg(unix)]
    {
        if let Some((_, sig @ 1..)) = outcome {
            reraise_fatal_signal(sig);
        }
        if stdout_epipe.load(AtomicOrdering::Acquire) {
            reraise_fatal_signal(libc::SIGPIPE);
        }
    }
    match outcome {
        Some((Ok(st), _)) => propagate_exit_status(st),
        Some((Err(_), _)) => 1,
        None => run_git_supervised(git_bin, args, None),
    }
}

/// Records in the lock file when its holder's run started (`0` = about to start).
fn note_run_start(mut lock_file: &File, started_mono: u64) {
    let _ = lock_file.rewind().and_then(|()| lock_file.write_all(&started_mono.to_le_bytes()));
}

/// See `note_run_start`. `None` means the first holder has not written yet, so its run is still ahead. A
/// stale value only costs a missed chance to share.
fn read_run_start(mut lock_file: &File) -> Option<u64> {
    let mut raw = [0u8; 8];
    lock_file.rewind().and_then(|()| lock_file.read_exact(&mut raw)).ok()?;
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

/// Loads a flight this caller may replay: a run that started after `arrival`, or one that finished within
/// `SEQ_REUSE_NANOS` whose repo stamp still holds. `stamp` caches the current stamp across calls.
fn read_flight(
    (sf_dir, data_path, key, inputs): FlightCtx<'_>,
    arrival: u64,
    stamp: &OnceCell<(StampOutcome, u64)>,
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
    // Herlihy-Wing linearizability: a run inside `[arrival, now]` is valid whatever changed around it.
    let ran_after_arrival = started_mono >= arrival;
    if !ran_after_arrival {
        if opt_stamp == STAMP_UNSUPPORTED_SENTINEL
            && now - completed_mono <= UNSUPPORTED_STAMP_COOLDOWN_NANOS
        {
            let _ = stamp.set((StampOutcome::Unsupported, 0));
            return None;
        }
        if opt_stamp < 2 || now - completed_mono > SEQ_REUSE_NANOS {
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
    let current = || stamp.get_or_init(|| compute_full_state_stamp_timed(inputs)).0;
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
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
        }
    }
    let ep = std::time::UNIX_EPOCH;
    std::time::SystemTime::now().duration_since(ep).map_or(0, |d| d.as_nanos() as u64)
}
