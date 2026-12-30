//! Linearizable start-after-arrival (`ZGITFLT8`) empty-tree diff & status storm singleflight
//! coalescer with bounded non-mmap `DIRC`/worktree stamping.

#[cfg(not(unix))]
use std::io::Write as _;
use std::{
    collections::{HashSet, VecDeque},
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Seek as _},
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
    auth::{cache_secret_for_file, fnv1a_128, keyed_fast_hash64, mix64, siphash24_keyed},
    plumbing::{flag_in, has_any_prefix},
    sys::{
        atomic_write_private, cache_root_dir, contains_subslice, create_private_dir_all, le_i32,
        le_u32, le_u64, open_private_ro, open_private_rw,
    },
};

use super::{
    arm_process_orphan_guard, configure_child_pre_exec, configured_timeout, direct_exec_git,
    is_already_orphaned, propagate_exit_status, reset_sigpipe_default, run_git_supervised,
    run_watched, scrub_internal_zgit_env, stdout_and_stderr_share_target,
};

#[cfg(unix)]
use super::{
    ACTIVE_LEADER_PGID, FORWARDED_SIGNAL, flush_patient, has_any_tty, has_stdio_tty,
    install_supervisor_signal_handlers, reraise_fatal_signal, reraise_forwarded_signal,
    set_raw_fd_nonblock, signal_is_ignored, stdout_is_pipe_or_socket, take_forwarded_signal,
    term_grace, write_all_patient,
};

const MAX_FLIGHT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERR: usize = 256 * 1024;

type FlightCtx<'a> = (&'a Path, &'a Path, &'a str, u64);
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
        let tty_ok = env::var_os("ZGIT_NO_GUARD").is_none()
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

#[inline]
fn check_pending_signal() {
    #[cfg(unix)]
    if let sig @ 1.. = take_forwarded_signal() {
        reraise_forwarded_signal(sig);
    }
}

pub fn run_empty_tree_diff_singleflight(git_bin: &Path, args: &[OsString]) -> i32 {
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

    let (key_hash, stripe) = compute_singleflight_hash_and_stripe(git_bin, args);
    // Uncontended solo fast lane: run supervised `git` directly under `slot_a.lock` without `.flight` I/O.
    let active_lock_path = sf_dir.join(format!("slot_{stripe:03x}_a.lock"));
    let Ok(active_lock) = open_private_rw(&active_lock_path, false).or_else(|e| {
        (e.kind() == io::ErrorKind::NotFound).then_some(()).ok_or(e)?;
        create_private_dir_all(&sf_dir)?;
        open_private_rw(&active_lock_path, false)
    }) else {
        return fallback_supervised();
    };
    if active_lock.try_lock().is_ok() {
        if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
            crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_LEADER);
        }
        let code = run_watched(git_bin, args, None, Some(args));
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

    let Some(pre_stamp) = quick_repo_state_stamp(args) else { return fallback_supervised() };
    let key = format!("{key_hash:032x}_{pre_stamp:016x}");
    let data_path = sf_dir.join(format!("{key}.flight"));
    let arrival = monotonic_nanos();

    // Orthogonal 12-bit batch stripe (`batch_<3hex>.lock`, 4,096 bounded lockfiles, zero unlinks).
    let b_stripe = (((key_hash >> 64) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 52) as u16;
    let Ok(lock_file) = open_private_rw(&sf_dir.join(format!("batch_{b_stripe:03x}.lock")), false)
    else {
        return fallback_supervised();
    };
    let deadline = Instant::now() + configured_timeout().unwrap_or(Duration::from_secs(60));
    let ctx: FlightCtx<'_> = (&sf_dir, &data_path, &key, pre_stamp);
    loop {
        check_pending_signal();
        if lock_file.try_lock().is_ok() {
            if let Some((c, b, ol)) = read_flight(ctx, arrival) {
                drop(lock_file);
                return replay_flight_output(c, &b[..ol], &b[ol..]);
            }
            // 1.1ms micro-batch window so burst siblings record `arrival < started_mono`.
            std::thread::sleep(Duration::from_micros(1_100));
            if crate::tools::get_recorded_route_kind() != crate::stats::ROUTE_ACCEL_LOG {
                crate::tools::set_recorded_route_kind(crate::stats::ROUTE_SF_LEADER);
            }
            return execute_leader(git_bin, args, ctx, lock_file);
        }

        // Poll `try_lock_shared` with 8ms-capped backoff so followers honor `deadline` and signals.
        let mut backoff_us = 100u64;
        while lock_file.try_lock_shared().is_err() {
            check_pending_signal();
            if Instant::now() >= deadline {
                return fallback_supervised();
            }
            std::thread::sleep(Duration::from_micros(backoff_us));
            backoff_us = (backoff_us * 2).min(8_000);
        }
        let _ = lock_file.unlock();
        if let Some((c, b, ol)) = read_flight(ctx, arrival) {
            return replay_flight_output(c, &b[..ol], &b[ol..]);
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
        0
    })
}

fn mtime_nanos(m: &fs::Metadata) -> Option<u128> {
    m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_nanos())
}

fn hash_file_meta_into(acc: &mut Vec<u8>, p: &Path) {
    if let Ok(cm) = fs::metadata(p) {
        acc.extend_from_slice(&cm.len().to_le_bytes());
        if let Some(ns) = mtime_nanos(&cm) {
            acc.extend_from_slice(&ns.to_le_bytes());
        }
    }
}

fn hash_index_tail_into(acc: &mut Vec<u8>, idx_path: &Path) {
    let Ok(mut f) = File::open(idx_path) else { return };
    let Ok(im) = f.metadata() else { return };
    let len = im.len();
    acc.extend_from_slice(&len.to_le_bytes());
    // Trailing 20-byte index SHA-1 catches same-size `git add` edits while ignoring stat refreshes.
    let mut tail = [0u8; 20];
    if len >= 20 && f.seek(io::SeekFrom::End(-20)).is_ok() && f.read_exact(&mut tail).is_ok() {
        acc.extend_from_slice(&tail);
    }
}

/// Conservative `(depends_on_worktree, enumerates_untracked_dirs)` allowlist for singleflight reuse.
fn singleflight_worktree_mode(args: &[OsString]) -> (bool, bool) {
    const CACHED_LS: &str =
        "-c --cached -s --stage -z -t -v --full-name --deduplicate --abbrev --eol";
    let Some(idx) = scan_sf_globals(args, None, false) else { return (true, true) };
    let Some(sub) = args.get(idx).map(|a| a.as_encoded_bytes()) else { return (true, true) };
    let pre_dd: Vec<&[u8]> =
        args[idx + 1..].iter().map(|a| a.as_encoded_bytes()).take_while(|&b| b != b"--").collect();
    match sub {
        b"ls-files" => {
            let others = pre_dd.iter().any(|&b| {
                matches!(b, b"-o" | b"--others")
                    || (b.len() >= 2 && b[0] == b'-' && b[1] != b'-' && b[1..].contains(&b'o'))
            });
            if others {
                return (true, true);
            }
            let cached_only = pre_dd.iter().all(|&b| {
                !b.starts_with(b"-") || flag_in(b, CACHED_LS) || b.starts_with(b"--abbrev=")
            });
            (!cached_only, false)
        }
        b"status" => {
            (true, !pre_dd.iter().any(|&b| matches!(b, b"-uno" | b"--untracked-files=no")))
        }
        b"diff" => {
            let is_cached = pre_dd.iter().any(|&b| matches!(b, b"--cached" | b"--staged"))
                && !pre_dd.iter().any(|&b| b == b"--no-index" || b.starts_with(b"--output"));
            (!is_cached, false)
        }
        _ => (true, false),
    }
}

fn hash_meta_full_into(acc: &mut Vec<u8>, p: &Path) {
    let Ok(cm) = fs::symlink_metadata(p) else {
        acc.push(0);
        return;
    };
    acc.push(1);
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
}

fn hash_small_file_contents_into(acc: &mut Vec<u8>, p: &Path, cap: usize) {
    hash_meta_full_into(acc, p);
    if let Ok(b) = crate::sys::read_bounded_regular_file(p, cap) {
        acc.extend_from_slice(&(b.len() as u32).to_le_bytes());
        acc.extend_from_slice(&b);
    }
}

fn hash_loose_refs_bounded(acc: &mut Vec<u8>, refs_root: &Path, rem: &mut usize) -> Option<()> {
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

fn stamp_untracked_dirs(acc: &mut Vec<u8>, wt_root: &Path) -> Option<()> {
    let (mut q, mut dirs, mut entries) =
        (VecDeque::from([wt_root.to_path_buf()]), Vec::new(), 0usize);
    while let Some(dir) = q.pop_front() {
        (dirs.len() < 256).then_some(())?;
        dirs.push(dir.clone());
        for ent in fs::read_dir(&dir).ok()?.flatten() {
            if ent.file_name().as_encoded_bytes() == b".git" {
                continue;
            }
            entries += 1;
            (entries <= 4_096).then_some(())?;
            if ent.file_type().ok()?.is_dir() {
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
    Some(())
}

fn stamp_wt_dircache(acc: &mut Vec<u8>, idx: &Path, wt: &Path, untracked: bool) -> Option<()> {
    hash_meta_full_into(acc, wt);
    let bytes = crate::sys::read_bounded_regular_file(idx, 32 * 1024 * 1024).ok()?;
    let mut seen_dirs = HashSet::<Vec<u8>>::with_capacity(64);
    let aborted = crate::index::scan_dircache_bytes(&bytes, 4_096, |rel_b, mode, _, _, _| {
        if (mode & 0o170000) == 0o160000 {
            return true;
        }
        let Some(rel_p) = crate::sys::path_from_os_bytes(rel_b) else { return true };
        let joined = wt.join(rel_p);
        if matches!(rel_b, b".gitignore" | b".gitattributes")
            || rel_b.ends_with(b"/.gitignore")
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
            if seen_dirs.len() >= 256 {
                return true;
            }
            seen_dirs.insert(parent_b.to_vec());
            if let Some(dir_p) = crate::sys::path_from_os_bytes(parent_b) {
                hash_meta_full_into(acc, &wt.join(dir_p));
            }
        }
        false
    })?;
    (!aborted).then_some(())?;
    if untracked { stamp_untracked_dirs(acc, wt) } else { Some(()) }
}

/// Contended-only repo identity + `HEAD`/refs/config/index-SHA1 + bounded `DIRC`/worktree stamp.
fn quick_repo_state_stamp(args: &[OsString]) -> Option<u64> {
    if ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"].iter().any(|k| env::var_os(k).is_some()) {
        return None;
    }
    let orig_cwd = env::current_dir().ok()?;
    let mut cur = orig_cwd.clone();
    scan_sf_globals(args, Some(&mut cur), true)?;

    let (wt_dep, needs_untracked_dirs) = singleflight_worktree_mode(args);
    let (discovered_wt, git_dir) = loop {
        let cand = cur.join(".git");
        if let Ok(m) = fs::metadata(&cand) {
            if m.is_dir() {
                break (Some(cur), cand);
            } else if m.is_file()
                && let Ok(raw) = crate::sys::read_bounded_regular_file(&cand, 4096)
                && let Some(rest) = raw.strip_prefix(b"gitdir: ")
                && let Ok(s) = std::str::from_utf8(rest.trim_ascii_end())
            {
                let gd = if Path::new(s).is_absolute() { PathBuf::from(s) } else { cur.join(s) };
                break (Some(cur), gd);
            }
        }
        if !cur.pop() {
            return None;
        }
    };

    let mut acc = Vec::with_capacity(512);
    acc.extend_from_slice(&boot_session_nonce().to_le_bytes());
    let canon_gd = fs::canonicalize(&git_dir).unwrap_or(git_dir);
    let canon_common = crate::sys::read_bounded_regular_file(&canon_gd.join("commondir"), 4096)
        .ok()
        .and_then(|raw| {
            let s = std::str::from_utf8(raw.trim_ascii_end()).ok().filter(|s| !s.is_empty())?;
            let joined =
                if Path::new(s).is_absolute() { PathBuf::from(s) } else { canon_gd.join(s) };
            Some(fs::canonicalize(&joined).unwrap_or(joined))
        })
        .unwrap_or_else(|| canon_gd.clone());

    if let Ok(cfg_b) = crate::sys::read_bounded_regular_file(&canon_common.join("config"), 262_144)
        && cfg_b.windows(8).any(|w| w.eq_ignore_ascii_case(b"worktree"))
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
    hash_loose_refs_bounded(&mut acc, &canon_common.join("refs"), &mut ref_budget)?;
    if canon_common != canon_gd {
        hash_file_meta_into(&mut acc, &canon_common.join("logs/HEAD"));
        hash_loose_refs_bounded(&mut acc, &canon_gd.join("refs"), &mut ref_budget)?;
    }

    let idx_path = env::var_os("GIT_INDEX_FILE")
        .filter(|v| !v.is_empty())
        .map(|os| if Path::new(&os).is_absolute() { PathBuf::from(os) } else { orig_cwd.join(os) })
        .unwrap_or_else(|| canon_gd.join("index"));
    hash_index_tail_into(&mut acc, &idx_path);

    const COMMON_FILES: &str =
        "config packed-refs reftable/tables.list info/exclude info/attributes info/grafts shallow";
    for rel in COMMON_FILES.split_ascii_whitespace() {
        hash_file_meta_into(&mut acc, &canon_common.join(rel));
    }
    if canon_common != canon_gd {
        for rel in ["config.worktree", "info/attributes"] {
            hash_file_meta_into(&mut acc, &canon_gd.join(rel));
        }
    }
    hash_small_file_contents_into(&mut acc, &canon_common.join("info/exclude"), 65_536);
    match discovered_wt {
        Some(ref wt) => {
            hash_small_file_contents_into(&mut acc, &wt.join(".gitignore"), 65_536);
            hash_small_file_contents_into(&mut acc, &wt.join(".gitattributes"), 65_536);
            if wt_dep {
                stamp_wt_dircache(&mut acc, &idx_path, wt, needs_untracked_dirs)?;
            }
        }
        None if wt_dep => return None,
        None => {}
    }
    Some(fnv1a_128(&acc) as u64)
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

fn compute_singleflight_hash_and_stripe(git_bin: &Path, args: &[OsString]) -> (u128, u16) {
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
    let h = fnv1a_128(&buf);
    (h, (mix64((h as u64) ^ ((h >> 64) as u64)) & 0x03ff) as u16)
}

fn flight_auth_tag(sec: &[u8; 32], key: &str, hdr: &[u8; 36], out_b: &[u8], err_b: &[u8]) -> u64 {
    let mut msg = [0u8; 60];
    msg[0..36].copy_from_slice(hdr);
    msg[36..44].copy_from_slice(&keyed_fast_hash64(sec, key.as_bytes()).to_le_bytes());
    msg[44..52].copy_from_slice(&keyed_fast_hash64(sec, out_b).to_le_bytes());
    msg[52..60].copy_from_slice(&keyed_fast_hash64(sec, err_b).to_le_bytes());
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

/// Drains `src` at wire speed into `saved` (`<= cap`) while feeding `q`.
fn drain<R: DrainSource>(
    src_opt: Option<R>,
    q: &BoundedByteQueue,
    (cap, slot): (usize, &SlotGuard),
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
        if (q.is_reader_closed() || !q.push(chunk[..n].to_vec())) && unshareable {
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
    ctx: FlightCtx<'_>,
    args: &[OsString],
    (t0, t1, code): (u64, u64, i32),
    (out_b, err_b): (&[u8], &[u8]),
) {
    let (sf_dir, data_path, key, pre_stamp) = ctx;
    if out_b.len() + err_b.len() > MAX_FLIGHT_BYTES
        || quick_repo_state_stamp(args) != Some(pre_stamp)
    {
        return;
    }
    let Some(secret) = cache_secret_for_file(sf_dir) else { return };
    let mut hdr = [0u8; 36];
    hdr[0..8].copy_from_slice(b"ZGITFLT8");
    hdr[8..16].copy_from_slice(&t0.to_le_bytes());
    hdr[16..24].copy_from_slice(&t1.to_le_bytes());
    hdr[24..28].copy_from_slice(&code.to_le_bytes());
    hdr[28..32].copy_from_slice(&(out_b.len() as u32).to_le_bytes());
    hdr[32..36].copy_from_slice(&(err_b.len() as u32).to_le_bytes());
    let mut payload = Vec::with_capacity(44 + out_b.len() + err_b.len());
    payload.extend_from_slice(&hdr);
    payload.extend_from_slice(&flight_auth_tag(&secret, key, &hdr, out_b, err_b).to_le_bytes());
    payload.extend_from_slice(out_b);
    payload.extend_from_slice(err_b);
    let _ = atomic_write_private(data_path, "flight", &payload, false);
}

fn execute_leader(git_bin: &Path, args: &[OsString], ctx: FlightCtx<'_>, guard: File) -> i32 {
    use std::thread::Builder;
    // Keep `SIGPIPE` ignored while leader runs; re-raise `SIGPIPE` AFTER reaping `child` and publishing `.flight`.
    #[cfg(unix)]
    let own_pgrp = !has_any_tty();
    #[cfg(not(unix))]
    let own_pgrp = true;
    let mut cmd = Command::new(git_bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0").args(args);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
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
            Builder::new().spawn_scoped(s, move || drain(se, eq_ref, (MAX_ERR, slot_ref)))
        else {
            abort_spawn(&mut child);
            return None;
        };
        let (out_b, out_exceeded) = drain(so, oq_ref, (MAX_FLIGHT_BYTES, slot_ref));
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
        if (completed_mono & 0x1f00) == 0 || out_b.len() >= 262_144 {
            prune_stale_flights(ctx.0);
        }
        if let Ok(ref st) = status
            && let Some(code) = st.code()
            && !out_exceeded
            && !err_exceeded
        {
            publish_flight(ctx, args, (started_mono, completed_mono, code), (&out_b, &err_b));
        }
        drop(slot_ref.lock().map(|mut g| g.take()));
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

fn read_flight(ctx: FlightCtx<'_>, arrival: u64) -> Option<(i32, Vec<u8>, usize)> {
    let (sf_dir, data_path, key, _) = ctx;
    let mut file = open_private_ro(data_path)?;
    let mut hdr44 = [0u8; 44];
    file.read_exact(&mut hdr44).ok()?;
    (&hdr44[0..8] == b"ZGITFLT8").then_some(())?;
    let hdr: [u8; 36] = hdr44[0..36].try_into().ok()?;
    let (started_mono, completed_mono, now) =
        (le_u64(&hdr, 8), le_u64(&hdr, 16), monotonic_nanos());
    // Herlihy-Wing linearizability: `[started_mono, completed_mono]` must lie inside `[arrival, now]`.
    if started_mono < arrival || completed_mono < started_mono || completed_mono > now {
        return None;
    }
    let (code, out_len, err_len) =
        (le_i32(&hdr, 24), le_u32(&hdr, 28) as usize, le_u32(&hdr, 32) as usize);
    let body_len = out_len.checked_add(err_len).filter(|&l| l <= MAX_FLIGHT_BYTES)?;
    let mut body = Vec::with_capacity(body_len);
    file.take((body_len + 1) as u64).read_to_end(&mut body).ok()?;
    (body.len() == body_len).then_some(())?;
    let sec = cache_secret_for_file(sf_dir)?;
    (flight_auth_tag(&sec, key, &hdr, &body[..out_len], &body[out_len..]) == le_u64(&hdr44, 36))
        .then_some((code, body, out_len))
}

fn prune_stale_flights(dir: &Path) {
    use std::time::SystemTime;
    const MAX_SF_DIR_BYTES: u64 = 64 * 1024 * 1024;
    let Ok(prune_lock) = open_private_rw(&dir.join(".prune.lock"), false) else { return };
    if prune_lock.try_lock().is_err() {
        return;
    }
    let now = SystemTime::now();
    let cutoff = now.checked_sub(Duration::from_secs(30)).unwrap_or(SystemTime::UNIX_EPOCH);
    let young_guard = now.checked_sub(Duration::from_secs(5)).unwrap_or(SystemTime::UNIX_EPOCH);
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
        kept.sort_by_key(|(mt, _, _)| *mt);
        for (mt, len, p) in kept {
            if total_bytes <= MAX_SF_DIR_BYTES {
                break;
            }
            if mt < young_guard && fs::remove_file(&p).is_ok() {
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
