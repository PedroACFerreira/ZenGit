//! `.zgmeta` (`ZGITMET2`) and `.zgwalk` (`ZGITWLK5`) sidecars, cache budget enforcement,
//! orphan/temp sweeping, and detached `ionice`/`nice` background autowarm spawning.

use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};

use crate::{
    auth::{cache_secret_for_file, sidecar_body_tag, siphash24_keyed},
    odb::{Oid20, ZERO_OID},
    sys::{
        atomic_write_private, create_private_dir_all, is_removable_mount_path, le_u32, le_u64,
        open_private_ro, open_private_rw, path_from_os_bytes,
    },
};

use super::{FORMAT_VERSION, FP_MAGIC, MAGIC, META_MAGIC, MappedIndex, RepoContext, WALK_MAGIC};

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
    let (Some(secret), Ok(idx_meta)) =
        (cache_secret_for_file(&meta_path), fs::metadata(cache_path))
    else {
        return;
    };
    let dir_bytes = common_git_dir.as_os_str().as_encoded_bytes();
    if dir_bytes.is_empty() || dir_bytes.len() > 8192 {
        return;
    }
    let mut payload = Vec::with_capacity(48 + dir_bytes.len());
    payload.extend_from_slice(META_MAGIC);
    payload.extend_from_slice(&zgidx_stat_stamp(&idx_meta));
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
    let secret = cache_secret_for_file(&meta_path)?;
    (sidecar_body_tag(&secret, &buf[8..payload_end]) == le_u64(buf, payload_end))
        .then_some((heap, payload_end))
}

pub(super) fn check_zgmeta_status(cache_path: &Path, idx_meta: &fs::Metadata) -> (bool, bool) {
    let mut stack = [0u8; 512];
    let Some((heap, _)) = read_repo_meta_bytes(cache_path, &mut stack) else {
        return (false, false);
    };
    let src: &[u8] = if heap.is_empty() { &stack } else { &heap };
    match <[u8; 32]>::try_from(&src[8..40]) {
        Ok(stamp) => (stamp != zgidx_stat_stamp(idx_meta), true),
        Err(_) => (false, false),
    }
}

fn read_repo_meta_sidecar(cache_path: &Path) -> Option<PathBuf> {
    let mut stack = [0u8; 512];
    let (heap, payload_end) = read_repo_meta_bytes(cache_path, &mut stack)?;
    let src: &[u8] = if heap.is_empty() { &stack } else { &heap };
    path_from_os_bytes(&src[40..payload_end])
}

pub(super) fn has_verified_fp_sidecar(
    cache_path: &Path,
    zgidx_header_tag: u64,
    cg_fp: u32,
    shallow_fp: u32,
) -> bool {
    let fp_path = cache_path.with_extension("zgfp");
    let Some(mut file) = open_private_ro(&fp_path) else { return false };
    let mut buf = [0u8; 32];
    if file.read_exact(&mut buf).is_err() || file.read(&mut [0u8; 1]).ok() != Some(0) {
        return false;
    }
    if &buf[0..8] != FP_MAGIC
        || le_u64(&buf, 8) != zgidx_header_tag
        || le_u32(&buf, 16) != cg_fp
        || le_u32(&buf, 20) != shallow_fp
    {
        return false;
    }
    cache_secret_for_file(&fp_path)
        .is_some_and(|secret| siphash24_keyed(&secret, &buf[0..24]) == le_u64(&buf, 24))
}

pub(super) fn write_verified_fp_sidecar(
    cache_path: &Path,
    zgidx_header_tag: u64,
    cg_fp: u32,
    shallow_fp: u32,
) {
    let fp_path = cache_path.with_extension("zgfp");
    let Some(secret) = cache_secret_for_file(&fp_path) else { return };
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(FP_MAGIC);
    buf[8..16].copy_from_slice(&zgidx_header_tag.to_le_bytes());
    buf[16..20].copy_from_slice(&cg_fp.to_le_bytes());
    buf[20..24].copy_from_slice(&shallow_fp.to_le_bytes());
    let mac = siphash24_keyed(&secret, &buf[0..24]);
    buf[24..32].copy_from_slice(&mac.to_le_bytes());
    let _ = atomic_write_private(&fp_path, "zgfp", &buf, false);
}

#[inline]
fn read_zgidx_magic_ver(path: &Path) -> Option<u32> {
    let mut hdr = [0u8; 12];
    open_private_ro(path)?
        .read_exact(&mut hdr)
        .ok()
        .filter(|()| &hdr[0..8] == MAGIC)
        .map(|()| le_u32(&hdr, 8))
}

const MAX_FORWARD_COMPAT_VERSIONS: u32 = 16;

pub(crate) fn is_newer_authentic_zgidx(path: &Path) -> bool {
    let Some((mut f, idx_meta)) = crate::sys::open_private_ro_meta(path) else { return false };
    let mut hdr = [0u8; 12];
    if f.read_exact(&mut hdr).is_err() || &hdr[0..8] != MAGIC {
        return false;
    }
    let v = le_u32(&hdr, 8);
    v > FORMAT_VERSION
        && v <= FORMAT_VERSION.saturating_add(MAX_FORWARD_COMPAT_VERSIONS)
        && check_zgmeta_status(path, &idx_meta) == (false, true)
}

#[inline]
fn is_orphan_repo_meta(p: &Path) -> bool {
    read_repo_meta_sidecar(p).is_some_and(|gd| !is_removable_mount_path(&gd) && !gd.exists())
}

pub(super) fn write_worktree_walk_sidecar(
    repo: &RepoContext,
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
    let file_bytes = fs::symlink_metadata(path).ok().filter(|m| m.is_file()).map_or(0, |m| m.len());
    let (common_git_dir, version) = (read_repo_meta_sidecar(path), read_zgidx_magic_ver(path));
    let (valid_current, num_commits, merges, saturated) =
        match MappedIndex::open(path).filter(MappedIndex::verify_words) {
            Some(m) => {
                let (sat, mrg) = m.saturated_and_merge_counts();
                (true, m.num_commits(), mrg, sat)
            }
            None => (false, 0, 0, 0),
        };
    ZgidxHeaderSummary {
        version,
        valid_current,
        num_commits,
        merges,
        saturated,
        file_bytes,
        common_git_dir,
    }
}

fn try_acquire_maint_lease(
    dir: &Path,
    lock_name: &str,
    min_interval: Duration,
) -> Option<fs::File> {
    let mut lf = open_private_rw(&dir.join(lock_name), false).ok()?;
    lf.try_lock().ok()?;
    let now = SystemTime::now();
    if lf
        .metadata()
        .ok()
        .filter(|m| m.len() > 0)
        .and_then(|m| m.modified().ok())
        .is_some_and(|mt| now.duration_since(mt).is_ok_and(|d| d < min_interval))
    {
        return None;
    }
    let _ = lf.set_len(0);
    let _ = lf.write_all(b"1");
    let _ = lf.set_modified(now);
    Some(lf)
}

pub(super) fn enforce_cache_budget_throttled(dir: &Path) -> (usize, u64) {
    try_acquire_maint_lease(dir, ".budget.lock", Duration::from_secs(30))
        .map_or((0, 0), |_| enforce_cache_budget(dir))
}

pub fn enforce_cache_budget(dir: &Path) -> (usize, u64) {
    const MAX_WALK_SIDECARS: usize = 128;
    let max_mb = env::var("ZGIT_CACHE_MAX_MB")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(512);
    if max_mb == 0 {
        return (0, 0);
    }
    let budget_bytes = max_mb.saturating_mul(1024 * 1024);
    let Ok(rd) = fs::read_dir(dir) else { return (0, 0) };
    let fresh_protect =
        SystemTime::now().checked_sub(Duration::from_secs(10)).unwrap_or(SystemTime::UNIX_EPOCH);
    let (mut total_bytes, mut raw_files, mut walk_files) = (0u64, Vec::new(), Vec::new());
    for ent in rd.flatten() {
        let p = ent.path();
        let ext = p.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("zgidx" | "zgwalk")) {
            continue;
        }
        let Ok(meta) = ent.metadata().ok().filter(|m| m.is_file()).ok_or(()) else { continue };
        let (len, mt) = (meta.len(), meta.modified().unwrap_or(SystemTime::UNIX_EPOCH));
        total_bytes = total_bytes.saturating_add(len);
        if ext == Some("zgwalk") { &mut walk_files } else { &mut raw_files }.push((mt, len, p));
    }
    let (mut removed_files, mut reclaimed) = (0usize, 0u64);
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
                remaining_walks -= 1;
                total_bytes = total_bytes.saturating_sub(len);
                reclaimed = reclaimed.saturating_add(len);
                removed_files += 1;
            }
        }
    }
    if total_bytes <= budget_bytes {
        return (removed_files, reclaimed);
    }
    let mut entries: Vec<(bool, SystemTime, u64, PathBuf)> = raw_files
        .into_iter()
        .map(|(mtime, len, p)| {
            let alive = (read_zgidx_magic_ver(&p) == Some(FORMAT_VERSION)
                || is_newer_authentic_zgidx(&p))
                && !is_orphan_repo_meta(&p);
            (alive, mtime, len, p)
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (alive, mtime, len, p) in entries {
        if total_bytes <= budget_bytes {
            break;
        }
        if alive && mtime >= fresh_protect {
            continue;
        }
        let Ok(lf) = open_private_rw(&p.with_extension("zgidx.lock"), false) else { continue };
        if lf.try_lock().is_ok() && fs::remove_file(&p).is_ok() {
            total_bytes = total_bytes.saturating_sub(len);
            reclaimed = reclaimed.saturating_add(len);
            removed_files += 1;
            for sub_ext in ["zgmeta", "zgfp", "zgidx.autowarm"] {
                let sp = p.with_extension(sub_ext);
                if let Ok(sm) = fs::metadata(&sp) {
                    reclaimed = reclaimed.saturating_add(sm.len());
                    removed_files += usize::from(fs::remove_file(&sp).is_ok());
                }
            }
        }
    }
    (removed_files, reclaimed)
}

pub(super) fn sweep_stale_cache_temps(dir: &Path) {
    const TMP_PATS: [&[u8]; 8] = [
        b".zgidx.tmp.",
        b".zgmeta.tmp.",
        b".zgfp.tmp.",
        b".zgwalk.tmp.",
        b".flight.tmp.",
        b".key.tmp.",
        b".route.tmp.",
        b".stats.tmp.",
    ];
    let Some(_lease) = try_acquire_maint_lease(dir, ".maint.lock", Duration::from_secs(60)) else {
        return;
    };
    let now = SystemTime::now();
    let cut = |secs| now.checked_sub(Duration::from_secs(secs)).unwrap_or(SystemTime::UNIX_EPOCH);
    let (tmp_cut, orphan_cut, idx_cut) = (cut(3600), cut(120), cut(30 * 24 * 3600));
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let nb = name.as_encoded_bytes();
        if nb.windows(8).any(|w| w == b".retire.") {
            let _ = fs::remove_file(ent.path());
            continue;
        }
        let is_zgit_tmp = TMP_PATS.iter().any(|pat| nb.windows(pat.len()).any(|w| w == *pat));
        let is_idx = nb.ends_with(b".zgidx");
        let cutoff = if is_zgit_tmp {
            tmp_cut
        } else if is_idx || nb.ends_with(b".zgwalk") {
            idx_cut
        } else {
            continue;
        };
        let (p, mtime) = (ent.path(), ent.metadata().ok().and_then(|m| m.modified().ok()));
        if is_idx {
            let bad_ver = !is_newer_authentic_zgidx(&p)
                && read_zgidx_magic_ver(&p).is_some_and(|v| v != FORMAT_VERSION);
            if (bad_ver || (mtime.is_some_and(|t| t < orphan_cut) && is_orphan_repo_meta(&p)))
                && remove_unlocked_zgidx(&p)
            {
                continue;
            }
        }
        if mtime.is_some_and(|t| t < cutoff) {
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
        let _ = fs::remove_file(p.with_extension("zgfp"));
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
    fs::metadata(cache_path.with_extension("zgidx.autowarm"))
        .and_then(|m| m.modified())
        .map_or(true, |mt| {
            SystemTime::now().duration_since(mt).map_or(true, |d| d >= Duration::from_secs(30))
        })
}

pub fn maybe_spawn_background_autowarm(git_bin: &Path, repo: &RepoContext) {
    #[cfg(any(unix, windows))]
    {
        let Some(cache_path) = repo.cache_path() else { return };
        if !is_autowarm_eligible(repo, &cache_path)
            || is_newer_authentic_zgidx(&cache_path)
            || repo.open_warm_index().is_some_and(|m| m.ensure_core_verified())
        {
            return;
        }
        let Some(parent_dir) = cache_path.parent() else { return };
        if create_private_dir_all(parent_dir).is_err() {
            return;
        }
        let Ok(lock_file) = open_private_rw(&cache_path.with_extension("zgidx.lock"), false) else {
            return;
        };
        if lock_file.try_lock().is_err() {
            return;
        }
        if !is_autowarm_eligible(repo, &cache_path)
            || is_newer_authentic_zgidx(&cache_path)
            || repo.open_warm_index().is_some_and(|m| m.ensure_core_verified())
        {
            return;
        }
        if let Ok(mut sf) = open_private_rw(&cache_path.with_extension("zgidx.autowarm"), true) {
            let _ = sf.write_all(b"1");
            let _ = sf.set_modified(SystemTime::now());
        }
        drop(lock_file);

        let Ok(exe) = env::current_exe().map(crate::sys::strip_win_verbatim) else { return };
        let mut cmd = Command::new(exe);
        crate::guard::scrub_internal_zgit_env(&mut cmd);
        cmd.env("ZGIT_GIT_BIN", crate::sys::strip_win_verbatim(git_bin.to_path_buf()))
            .env("ZGIT_AUTOWARM_CHILD", "1")
            .env("ZGIT_NO_AUTOWARM", "1")
            .env("ZGIT_NO_STATS", "1")
            .env_remove("ZGIT_FORCE_AUTOWARM");
        if repo.worktree_root.is_some() {
            cmd.arg("-C").arg(crate::sys::strip_win_verbatim(repo.work_base.clone()));
        } else {
            cmd.arg("--git-dir").arg(crate::sys::strip_win_verbatim(repo.git_dir.clone()));
        }
        cmd.arg("--rebuild-index").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(unix)]
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                crate::guard::restore_file_size_signal();
                crate::sys::close_extra_fds_from(3);
                let _ = libc::setsid();
                let _ = libc::nice(10);
                #[cfg(target_os = "linux")]
                if libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13) < 0 {
                    let _ = libc::syscall(libc::SYS_ioprio_set, 1, 0, (2 << 13) | 7);
                }
                Ok(())
            });
        }
        #[cfg(unix)]
        let _ = cmd.spawn();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0240);
            crate::sys::spawn_without_std_handle_inherit(&mut cmd);
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (git_bin, repo);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maint_lease_self_heals_future_mtime_and_throttles_fresh_mtime() {
        let base = env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .or_else(|| env::current_dir().ok().map(|d| d.join("target")))
            .unwrap_or_else(env::temp_dir)
            .join(format!("zgit-maint-lease-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let lf = try_acquire_maint_lease(&base, ".maint.lock", Duration::from_secs(30));
        assert!(lf.is_some());
        drop(lf);
        assert!(try_acquire_maint_lease(&base, ".maint.lock", Duration::from_secs(30)).is_none());
        assert!(
            try_acquire_maint_lease(&base, ".budget.lock", Duration::from_secs(30)).is_some(),
            "temp sweep lease must not starve post-build cache budget enforcement"
        );

        let lock_path = base.join(".maint.lock");
        let future = SystemTime::now() + Duration::from_secs(86_400);
        open_private_rw(&lock_path, false).unwrap().set_modified(future).unwrap();
        let healed = try_acquire_maint_lease(&base, ".maint.lock", Duration::from_secs(30));
        assert!(healed.is_some(), "future mtime must self-heal instead of wedging lease");
        drop(healed);
        assert!(try_acquire_maint_lease(&base, ".maint.lock", Duration::from_secs(30)).is_none());

        let _ = fs::remove_dir_all(&base);
    }
}
