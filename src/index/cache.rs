//! `.zgmeta` (`ZGITMET2`) and `.zgwalk` (`ZGITWLK5`) sidecars, cache budget enforcement,
//! orphan/temp sweeping, and detached `ionice`/`nice` background autowarm spawning.

use std::{
    env,
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};

use crate::{
    auth::{cache_secret_for_file, sidecar_body_tag},
    odb::{Oid20, ZERO_OID},
    sys::{
        atomic_write_private, create_private_dir_all, is_removable_mount_path, le_u32, le_u64,
        open_private_ro, open_private_rw, path_from_os_bytes,
    },
};

use super::{FORMAT_VERSION, MAGIC, META_MAGIC, MappedIndex, RepoContext, WALK_MAGIC};

pub struct ZgidxHeaderSummary {
    pub version: Option<u32>,
    pub valid_current: bool,
    pub num_commits: usize,
    pub merges: usize,
    pub saturated: usize,
    pub file_bytes: u64,
    pub common_git_dir: Option<PathBuf>,
}

#[inline]
fn zgidx_stat_stamp(meta: &fs::Metadata) -> [u8; 32] {
    let mut out = [0u8; 32];
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        out[0..8].copy_from_slice(&meta.dev().to_le_bytes());
        out[8..16].copy_from_slice(&meta.ino().to_le_bytes());
        out[16..24].copy_from_slice(&meta.len().to_le_bytes());
        out[24..28].copy_from_slice(&(meta.mtime() as u32).to_le_bytes());
        out[28..32].copy_from_slice(&(meta.mtime_nsec() as u32).to_le_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        out[0..8].copy_from_slice(&meta.creation_time().to_le_bytes());
        out[8..16].copy_from_slice(&meta.file_size().to_le_bytes());
        out[16..24].copy_from_slice(&meta.last_write_time().to_le_bytes());
    }
    #[cfg(not(any(unix, windows)))]
    {
        out[8..16].copy_from_slice(&meta.len().to_le_bytes());
        if let Ok(mt) = meta.modified()
            && let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH)
        {
            out[16..24].copy_from_slice(&d.as_secs().to_le_bytes());
            out[24..28].copy_from_slice(&d.subsec_nanos().to_le_bytes());
        }
    }
    out
}

pub(super) fn write_repo_meta_sidecar(cache_path: &Path, common_git_dir: &Path) {
    let meta_path = cache_path.with_extension("zgmeta");
    let Some(secret) = cache_secret_for_file(&meta_path) else {
        return;
    };
    let Ok(idx_meta) = fs::metadata(cache_path) else {
        return;
    };
    let dir_bytes = common_git_dir.as_os_str().as_encoded_bytes();
    if dir_bytes.is_empty() || dir_bytes.len() > 8192 {
        return;
    }
    let stamp = zgidx_stat_stamp(&idx_meta);
    let mut payload = Vec::with_capacity(48 + dir_bytes.len());
    payload.extend_from_slice(META_MAGIC);
    payload.extend_from_slice(&stamp);
    payload.extend_from_slice(dir_bytes);
    let tag = sidecar_body_tag(&secret, &payload[8..]);
    payload.extend_from_slice(&tag.to_le_bytes());
    let _ = atomic_write_private(&meta_path, "zgmeta", &payload, false);
}

fn read_repo_meta_bytes(cache_path: &Path, stack: &mut [u8; 512]) -> Option<(Vec<u8>, usize)> {
    let meta_path = cache_path.with_extension("zgmeta");
    let mut file = open_private_ro(&meta_path)?;
    let mut n = 0usize;
    while n < stack.len() {
        match file.read(&mut stack[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let mut heap = Vec::new();
    let buf: &[u8] = if n == stack.len() {
        heap.extend_from_slice(stack);
        file.take(8500).read_to_end(&mut heap).ok()?;
        &heap
    } else {
        &stack[..n]
    };
    if buf.len() < 49 || &buf[0..8] != META_MAGIC {
        return None;
    }
    let payload_end = buf.len() - 8;
    let stored_tag = le_u64(buf, payload_end);
    let secret = cache_secret_for_file(&meta_path)?;
    if sidecar_body_tag(&secret, &buf[8..payload_end]) != stored_tag {
        return None;
    }
    Some((heap, payload_end))
}

pub(super) fn check_zgmeta_status(cache_path: &Path, idx_meta: &fs::Metadata) -> (bool, bool) {
    let mut stack = [0u8; 512];
    let Some((heap, _)) = read_repo_meta_bytes(cache_path, &mut stack) else {
        return (false, false);
    };
    let src: &[u8] = if heap.is_empty() { &stack } else { &heap };
    let Ok(stamp): Result<[u8; 32], _> = src[8..40].try_into() else {
        return (false, false);
    };
    (stamp != zgidx_stat_stamp(idx_meta), true)
}

pub(super) fn read_repo_meta_sidecar(cache_path: &Path) -> Option<PathBuf> {
    let mut stack = [0u8; 512];
    let (heap, payload_end) = read_repo_meta_bytes(cache_path, &mut stack)?;
    let src: &[u8] = if heap.is_empty() { &stack } else { &heap };
    path_from_os_bytes(&src[40..payload_end]).or_else(|| {
        let os = unsafe { OsString::from_encoded_bytes_unchecked(src[40..payload_end].to_vec()) };
        Some(PathBuf::from(os))
    })
}

pub(super) fn write_worktree_walk_sidecar(
    repo: &RepoContext,
    _idx: &MappedIndex,
    head: &Oid20,
    walk: &[Oid20],
) -> Option<()> {
    if walk.is_empty() || u32::try_from(walk.len()).is_err() {
        return None;
    }
    let sidecar = repo.walk_sidecar_path(head)?;
    let secret = cache_secret_for_file(&sidecar)?;
    let mut payload = Vec::with_capacity(40 + walk.len() * 20);
    payload.extend_from_slice(WALK_MAGIC);
    payload.extend_from_slice(head);
    payload.extend_from_slice(&(walk.len() as u32).to_le_bytes());
    for oid in walk {
        payload.extend_from_slice(oid);
    }
    let tag = sidecar_body_tag(&secret, &payload[8..]);
    payload.extend_from_slice(&tag.to_le_bytes());
    atomic_write_private(&sidecar, "zgwalk", &payload, true).ok()
}

pub fn inspect_zgidx_entry(path: &Path) -> ZgidxHeaderSummary {
    let file_bytes = fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);
    let common_git_dir = read_repo_meta_sidecar(path);
    let mut hdr = [0u8; 16];
    let version = open_private_ro(path)
        .and_then(|mut f| f.read_exact(&mut hdr).ok().map(|()| hdr))
        .and_then(|h| (&h[0..8] == MAGIC).then(|| le_u32(&h, 8)));
    if let Some(m) = MappedIndex::open(path).filter(MappedIndex::verify_words) {
        let (sat, mrg) = m.saturated_and_merge_counts();
        ZgidxHeaderSummary {
            version,
            valid_current: true,
            num_commits: m.num_commits(),
            merges: mrg,
            saturated: sat,
            file_bytes,
            common_git_dir,
        }
    } else {
        ZgidxHeaderSummary {
            version,
            valid_current: false,
            num_commits: 0,
            merges: 0,
            saturated: 0,
            file_bytes,
            common_git_dir,
        }
    }
}

fn try_acquire_maint_lease(dir: &Path, min_interval: Duration) -> Option<fs::File> {
    let lock_path = dir.join(".maint.lock");
    let mut lf = open_private_rw(&lock_path, false).ok()?;
    lf.try_lock().ok()?;
    let now = SystemTime::now();
    if let Ok(m) = lf.metadata()
        && m.len() > 0
        && let Ok(mt) = m.modified()
        && now.duration_since(mt).unwrap_or_default() < min_interval
    {
        return None;
    }
    let _ = lf.set_len(0);
    let _ = lf.write_all(b"1");
    let _ = lf.set_modified(now);
    Some(lf)
}

pub(super) fn enforce_cache_budget_throttled(dir: &Path) -> (usize, u64) {
    let Some(_lease) = try_acquire_maint_lease(dir, Duration::from_secs(30)) else {
        return (0, 0);
    };
    enforce_cache_budget(dir)
}

pub fn enforce_cache_budget(dir: &Path) -> (usize, u64) {
    const MAX_WALK_SIDECARS: usize = 128;
    let max_mb: u64 = env::var("ZGIT_CACHE_MAX_MB")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(512);
    if max_mb == 0 {
        return (0, 0);
    }
    let budget_bytes = max_mb.saturating_mul(1024 * 1024);
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let now = SystemTime::now();
    let fresh_protect = now
        .checked_sub(Duration::from_secs(10))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut total_bytes: u64 = 0;
    let mut raw_files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    let mut walk_files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        let ext = p.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("zgidx" | "zgwalk")) {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let len = meta.len();
        total_bytes = total_bytes.saturating_add(len);
        let mt = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if ext == Some("zgwalk") {
            walk_files.push((mt, len, p));
        } else {
            raw_files.push((mt, len, p));
        }
    }
    let mut removed_files = 0usize;
    let mut reclaimed = 0u64;
    if walk_files.len() > MAX_WALK_SIDECARS || total_bytes > budget_bytes {
        walk_files.sort_by_key(|(mt, _, _)| *mt);
        let mut remaining_walks = walk_files.len();
        for (mtime, len, wp) in walk_files {
            if remaining_walks <= MAX_WALK_SIDECARS && total_bytes <= budget_bytes {
                break;
            }
            if mtime >= fresh_protect && remaining_walks <= MAX_WALK_SIDECARS * 2 {
                continue;
            }
            if fs::remove_file(&wp).is_ok() {
                remaining_walks = remaining_walks.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(len);
                reclaimed = reclaimed.saturating_add(len);
                removed_files += 1;
            }
        }
    }
    if total_bytes <= budget_bytes {
        return (removed_files, reclaimed);
    }
    let mut entries: Vec<(bool, SystemTime, u64, PathBuf)> = Vec::with_capacity(raw_files.len());
    for (mtime, len, p) in raw_files {
        let mut stale_or_dead = false;
        if let Some(mut f) = open_private_ro(&p) {
            let mut hdr = [0u8; 12];
            if f.read_exact(&mut hdr).is_err()
                || &hdr[0..8] != MAGIC
                || le_u32(&hdr, 8) != FORMAT_VERSION
            {
                stale_or_dead = true;
            }
        } else {
            stale_or_dead = true;
        }
        if !stale_or_dead
            && let Some(gd) = read_repo_meta_sidecar(&p)
            && !is_removable_mount_path(&gd)
            && !gd.exists()
        {
            stale_or_dead = true;
        }
        entries.push((!stale_or_dead, mtime, len, p));
    }
    // Evict stale/dead entries first (`false < true`), then oldest `mtime` first.
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (alive, mtime, len, p) in entries {
        if total_bytes <= budget_bytes {
            break;
        }
        if alive && mtime >= fresh_protect {
            continue;
        }
        let Ok(lf) = open_private_rw(&p.with_extension("zgidx.lock"), false) else {
            continue;
        };
        if lf.try_lock().is_err() {
            continue;
        }
        if fs::remove_file(&p).is_ok() {
            total_bytes = total_bytes.saturating_sub(len);
            reclaimed = reclaimed.saturating_add(len);
            removed_files += 1;
            for sub_ext in ["zgmeta", "zgidx.autowarm"] {
                let sp = p.with_extension(sub_ext);
                if let Ok(sm) = fs::metadata(&sp) {
                    reclaimed = reclaimed.saturating_add(sm.len());
                    if fs::remove_file(&sp).is_ok() {
                        removed_files += 1;
                    }
                }
            }
        }
    }
    (removed_files, reclaimed)
}

pub(super) fn sweep_stale_cache_temps(dir: &Path) {
    let Some(_lease) = try_acquire_maint_lease(dir, Duration::from_secs(60)) else {
        return;
    };
    let now = SystemTime::now();
    let tmp_cut = now
        .checked_sub(Duration::from_secs(3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let orphan_cut = now
        .checked_sub(Duration::from_secs(120))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let idx_cut = now
        .checked_sub(Duration::from_secs(30 * 24 * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let nb = name.as_encoded_bytes();
        let is_retire = nb.windows(8).any(|w| w == b".retire.");
        if is_retire {
            let _ = fs::remove_file(ent.path());
            continue;
        }
        let is_zgit_tmp = nb.windows(11).any(|w| w == b".zgidx.tmp.")
            || nb.windows(12).any(|w| w == b".zgmeta.tmp.")
            || nb.windows(12).any(|w| w == b".zgwalk.tmp.")
            || nb.windows(12).any(|w| w == b".flight.tmp.")
            || nb.windows(9).any(|w| w == b".key.tmp.")
            || nb.windows(11).any(|w| w == b".route.tmp.")
            || nb.windows(11).any(|w| w == b".stats.tmp.");
        let is_idx = nb.ends_with(b".zgidx");
        let cutoff = if is_zgit_tmp {
            tmp_cut
        } else if is_idx || nb.ends_with(b".zgwalk") {
            idx_cut
        } else {
            continue;
        };
        let mtime = ent.metadata().ok().and_then(|m| m.modified().ok());
        if is_idx {
            let p = ent.path();
            let mut drop_entry = false;
            if let Some(mut f) = open_private_ro(&p) {
                let mut hdr = [0u8; 12];
                if f.read_exact(&mut hdr).is_ok()
                    && &hdr[0..8] == MAGIC
                    && le_u32(&hdr, 8) != FORMAT_VERSION
                {
                    drop_entry = true;
                }
            }
            if !drop_entry
                && mtime.is_some_and(|t| t < orphan_cut)
                && let Some(git_dir) = read_repo_meta_sidecar(&p)
                && !is_removable_mount_path(&git_dir)
                && !git_dir.exists()
            {
                drop_entry = true;
            }
            if drop_entry && remove_unlocked_zgidx(&p) {
                continue;
            }
        }
        if mtime.is_some_and(|t| t < cutoff) {
            let p = ent.path();
            if is_idx {
                let _ = remove_unlocked_zgidx(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn remove_unlocked_zgidx(p: &Path) -> bool {
    if let Ok(lf) = open_private_rw(&p.with_extension("zgidx.lock"), false)
        && lf.try_lock().is_ok()
    {
        let _ = fs::remove_file(p);
        let _ = fs::remove_file(p.with_extension("zgmeta"));
        let _ = fs::remove_file(p.with_extension("zgidx.autowarm"));
        return true;
    }
    false
}

pub(super) fn is_autowarm_eligible(repo: &RepoContext, cache_path: &Path) -> bool {
    if repo.cfg.index_off
        || repo.cfg.passthrough_only
        || !repo.is_trusted_same_owner_worktree()
        || repo.head_oid.is_none_or(|h| h == ZERO_OID)
        || env::var_os("ZGIT_NO_AUTOWARM").is_some()
        || env::var_os("ZGIT_AUTOWARM_CHILD").is_some()
        || (env::var_os("ZGIT_REPORT_ROUTE_FILE").is_some()
            && env::var_os("ZGIT_FORCE_AUTOWARM").is_none())
    {
        return false;
    }
    let stamp_path = cache_path.with_extension("zgidx.autowarm");
    if let Ok(meta) = fs::metadata(&stamp_path)
        && let Ok(mtime) = meta.modified()
        && SystemTime::now()
            .duration_since(mtime)
            .is_ok_and(|d| d < Duration::from_secs(30))
    {
        return false;
    }
    true
}

pub fn maybe_spawn_background_autowarm(git_bin: &Path, repo: &RepoContext) {
    #[cfg(any(unix, windows))]
    {
        let Some(cache_path) = repo.cache_path() else {
            return;
        };
        if !is_autowarm_eligible(repo, &cache_path) {
            return;
        }
        let stamp_path = cache_path.with_extension("zgidx.autowarm");
        let now = SystemTime::now();
        if repo
            .open_warm_index()
            .is_some_and(|m| m.ensure_core_verified())
        {
            return;
        }
        let Some(parent_dir) = cache_path.parent() else {
            return;
        };
        if create_private_dir_all(parent_dir).is_err() {
            return;
        }
        let Ok(lock_file) = open_private_rw(&cache_path.with_extension("zgidx.lock"), false) else {
            return;
        };
        if lock_file.try_lock().is_err() {
            return;
        }
        if let Ok(mut sf) = open_private_rw(&stamp_path, true) {
            let _ = sf.write_all(b"1");
            let _ = sf.set_modified(now);
        }
        drop(lock_file);

        let Ok(exe) = env::current_exe() else { return };
        let mut cmd = Command::new(exe);
        crate::guard::scrub_internal_zgit_env(&mut cmd);
        cmd.env("ZGIT_GIT_BIN", git_bin)
            .env("ZGIT_AUTOWARM_CHILD", "1")
            .env("ZGIT_NO_AUTOWARM", "1")
            .env("ZGIT_NO_STATS", "1")
            .env_remove("ZGIT_FORCE_AUTOWARM");
        if repo.worktree_root.is_some() {
            cmd.arg("-C").arg(&repo.work_base);
        } else {
            cmd.arg("--git-dir").arg(&repo.git_dir);
        }
        cmd.arg("--rebuild-index")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                crate::guard::restore_file_size_signal();
                // Mark every inherited descriptor `>= 3` `FD_CLOEXEC` (without closing Rust's own
                // `CLOEXEC` exec-error pipe before `execve`) so the detached background rebuild can
                // never hold open a caller's `flock` fd, socket, or pipeline write-end.
                #[cfg(target_os = "linux")]
                let cloexec_done = {
                    let first_fd: libc::c_uint = 3;
                    let flags: libc::c_uint = 4;
                    libc::syscall(libc::SYS_close_range, first_fd, u32::MAX, flags) == 0
                };
                #[cfg(not(target_os = "linux"))]
                let cloexec_done = false;
                if !cloexec_done {
                    let mut rl = libc::rlimit {
                        rlim_cur: 1024,
                        rlim_max: 1024,
                    };
                    let upper = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                        rl.rlim_cur.min(4096) as libc::c_int
                    } else {
                        1024
                    };
                    for fd in 3..upper {
                        let fl = libc::fcntl(fd, libc::F_GETFD);
                        if fl >= 0 && (fl & libc::FD_CLOEXEC) == 0 {
                            let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                        }
                    }
                }
                let _ = libc::setsid();
                let _ = libc::nice(10);
                #[cfg(target_os = "linux")]
                {
                    if libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13) < 0 {
                        let _ = libc::syscall(libc::SYS_ioprio_set, 1, 0, (2 << 13) | 7);
                    }
                }
                Ok(())
            });
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0240);
        }
        let _ = cmd.spawn();
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (git_bin, repo);
}
