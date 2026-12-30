//! Multi-core streaming `ZGITIDX1` builder (`BlockWordsWriter`), incremental
//! `load_or_update_index`, `ensure_oids_indexed`, and `open_pending_head_window`.

use std::{
    cmp::Ordering,
    collections::HashSet,
    env,
    ffi::OsString,
    fs::{self, File},
    io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering},
        mpsc::sync_channel,
    },
    time::Duration,
};

use crate::{
    auth::{cache_secret_for_file, keyed_fast_hash64},
    odb::{GitOdb, Oid20, ZERO_OID, compute_shallow_fingerprint, hex_oid, parse_hex_oid},
    sys::{
        acquire_swarm_worker_budget, atomic_replace_file, create_private_dir_all, le_u32, le_u64,
        open_private_ro, open_private_rw, open_private_temp, sync_if_background, try_lock_bounded,
        write_all_at_file,
    },
};

use super::{
    BUILD_BATCH_SIZE, BUILD_CHANNEL_BATCHES, CORE_BLOCK_BYTES, FORMAT_VERSION, GEN_MAX, HEADER_LEN,
    MAGIC, MappedIndex, NONE_CID, PARENT_UNINDEXED_BIT, REPO_FLAG_CLOCK_SKEW,
    REPO_FLAG_COMPLETE_DAG, REPO_FLAG_HAD_COMMIT_GRAPH, REPO_FLAG_MAIN_WALK_LINEAR, RepoContext,
    TS34_MASK, WORDS_BLOCK_U64,
    cache::{
        enforce_cache_budget_throttled, has_verified_fp_sidecar, sweep_stale_cache_temps,
        write_repo_meta_sidecar, write_worktree_walk_sidecar,
    },
    extract::{BuiltCommit, build_single_commit_resilient, shrink_builder_tls},
    hash_u64_tags, header_tag,
    refs::{PackedRefsCache, for_each_other_worktree_head, resolve_worktree_head_raw},
    repo::{apply_git_context, history_overridden_loose},
    table_offsets, try_ficlone,
};

#[derive(Clone, Copy)]
struct StagedCommit(Oid20, u64, Option<Oid20>, Option<Oid20>, bool, u64);

static ACTIVE_WARM_REPOS: AtomicUsize = AtomicUsize::new(1);

pub(crate) fn set_active_warm_repos(n: usize) {
    ACTIVE_WARM_REPOS.store(n.max(1), AtomicOrdering::Relaxed);
}

fn scoped_worker_count(total_missing: usize) -> usize {
    if total_missing <= 24 {
        return 1;
    }
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let outer = ACTIVE_WARM_REPOS.load(AtomicOrdering::Relaxed).max(1);
    let max_t = if env::var_os("ZGIT_AUTOWARM_CHILD").is_some() {
        4
    } else if let Some(n) = env::var("ZGIT_BUILD_THREADS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| (1..=64).contains(&n))
    {
        n
    } else {
        (cores / (2 * outer)).clamp(1, 8)
    };
    total_missing.div_ceil(16).clamp(1, max_t)
}

fn encode_zgidx_header(
    secret: &[u8; 32],
    counts: (usize, usize, usize),
    head: &Oid20,
    tags: (u64, u64),
    fps: (u32, u32, u32),
) -> [u8; HEADER_LEN] {
    let hdr_tag = header_tag(secret, counts, head, tags, fps);
    let mut h = [0u8; HEADER_LEN];
    h[0..8].copy_from_slice(MAGIC);
    let u32_head = [FORMAT_VERSION, counts.0 as u32, counts.1 as u32, counts.2 as u32];
    for (i, v) in u32_head.into_iter().enumerate() {
        h[8 + i * 4..12 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    h[24..44].copy_from_slice(head);
    for (i, v) in [hdr_tag, tags.0, tags.1].into_iter().enumerate() {
        h[44 + i * 8..52 + i * 8].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [fps.0, fps.1, fps.2].into_iter().enumerate() {
        h[68 + i * 4..72 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    h
}

#[inline]
fn pack_meta_word(w_off: usize, nw: usize, flags: u16) -> u64 {
    (w_off as u64) | ((nw as u64) << 32) | ((flags as u64) << 51)
}

#[inline]
fn commit_obj_alive(odb: &GitOdb, oid: &Oid20) -> bool {
    odb.is_in_commit_graph(oid) || odb.read_object_header_info(oid).is_some()
}

fn extend_missing_unique(
    missing: &mut Vec<Oid20>,
    prev: Option<&MappedIndex>,
    extra: impl IntoIterator<Item = Oid20>,
) {
    let mut seen: HashSet<Oid20> = missing.iter().copied().collect();
    for oid in extra {
        if prev.is_none_or(|p| p.lookup_oid(&oid).is_none()) && seen.insert(oid) {
            missing.push(oid);
        }
    }
}

fn collect_missing_unique(prev: Option<&MappedIndex>, walked: &[Oid20]) -> Vec<Oid20> {
    let mut out = Vec::new();
    extend_missing_unique(&mut out, prev, walked.iter().copied());
    out
}

fn install_staged_index(tmp: &Path, cp: &Path, common: &Path) -> Option<MappedIndex> {
    if atomic_replace_file(tmp, cp).is_err() {
        let _ = fs::remove_file(tmp);
        return None;
    }
    let _ = fs::remove_file(cp.with_extension("zgfp"));
    write_repo_meta_sidecar(cp, common);
    MappedIndex::open(cp)
}

fn finalize_walk(
    repo: &RepoContext,
    mut idx: MappedIndex,
    hd: &Oid20,
    walk: &[Oid20],
    lock: File,
    budget_dir: Option<&Path>,
) -> Option<MappedIndex> {
    if *hd != idx.head_oid && !idx.has_current_walk(repo, hd) {
        write_worktree_walk_sidecar(repo, hd, walk)?;
        let _ = idx.wt_walk_cache.take();
    }
    drop(lock);
    if let Some(dir) = budget_dir {
        enforce_cache_budget_throttled(dir);
    }
    idx.has_current_walk(repo, hd).then_some(idx)
}

#[inline]
fn has_unindexed_parent_edge(op0: u32, op1: u32) -> bool {
    (op0 & PARENT_UNINDEXED_BIT) != 0
        || ((op1 & PARENT_UNINDEXED_BIT) != 0 && (op1 & !PARENT_UNINDEXED_BIT) == NONE_CID)
}

pub fn load_or_update_index(
    git_bin: &Path,
    repo: &RepoContext,
    global_args: &[OsString],
    force_rebuild: bool,
) -> Option<MappedIndex> {
    if repo.cfg.index_off || repo.cfg.passthrough_only {
        return None;
    }
    let (hd, cp, common) =
        (repo.head_oid.filter(|&h| h != ZERO_OID)?, repo.cache_path()?, &repo.common_git_dir);
    let mut init_open = MappedIndex::open(&cp);
    let odb = GitOdb::open_with_verified_fp(common, init_open.as_ref().map(|m| m.cg_fp))?;
    let (cg_fp, shallow_fp) =
        (odb.commit_graph_fingerprint()?, compute_shallow_fingerprint(common)?);
    let is_autowarm = env::var_os("ZGIT_AUTOWARM_CHILD").is_some();
    let up_to_date = |m: &MappedIndex| {
        m.cg_fp == cg_fp
            && m.has_current_walk(repo, &hd)
            && (!is_autowarm || unindexed_commit_ref_tips(repo, &odb, Some(m), None).is_empty())
    };
    let check_valid = |m: &MappedIndex| {
        m.shallow_fp == shallow_fp
            && up_to_date(m)
            && m.ensure_core_verified()
            && m.ensure_btags_verified()
            && !m.has_corrupt_block()
    };
    if !force_rebuild
        && let Some(m) = init_open.take()
        && check_valid(&m)
    {
        return Some(m);
    }
    if (!force_rebuild || env::var_os("ZGIT_AUTOWARM_CHILD").is_some())
        && super::cache::is_newer_authentic_zgidx(&cp)
    {
        return None;
    }
    drop(init_open);

    let parent_dir = cp.parent()?;
    create_private_dir_all(parent_dir).ok()?;
    sweep_stale_cache_temps(parent_dir);

    let lock = open_private_rw(&cp.with_extension("zgidx.lock"), false).ok()?;
    let wait = if force_rebuild {
        Duration::from_secs(5)
    } else if cp.is_file() {
        Duration::from_millis(750)
    } else {
        Duration::from_millis(200)
    };
    match crate::sys::try_lock_exclusive_status(&lock) {
        crate::sys::LockTry::Acquired | crate::sys::LockTry::Unsupported => {}
        crate::sys::LockTry::Contended if try_lock_bounded(&lock, wait) => {}
        crate::sys::LockTry::Contended => {
            return MappedIndex::open(&cp).filter(check_valid);
        }
    }
    if (!force_rebuild || env::var_os("ZGIT_AUTOWARM_CHILD").is_some())
        && super::cache::is_newer_authentic_zgidx(&cp)
    {
        return None;
    }
    if !force_rebuild && let Some(m) = MappedIndex::open(&cp).filter(check_valid) {
        return Some(m);
    }
    let mut existing = (!force_rebuild)
        .then(|| MappedIndex::open(&cp))
        .flatten()
        .filter(|m| m.shallow_fp == shallow_fp && m.verify_words());
    if let Some(m) = existing.take_if(|m| up_to_date(m)) {
        return Some(m);
    }

    let linked_wt = repo.git_dir != *common;
    let mut cg_ok = existing.as_ref().is_some_and(|p| {
        p.cg_fp == cg_fp
            || has_verified_fp_sidecar(&cp, p.header_tag, cg_fp, shallow_fp)
            || prev_timestamps_and_parents_unchanged(p, &odb)
    });
    if !cg_ok && existing.as_ref().is_some_and(|p| prev_has_pruned_commit(p, &odb)) {
        existing = None;
    }

    let min_ff_ts = |prev: &MappedIndex| {
        ((prev.repo_flags & REPO_FLAG_MAIN_WALK_LINEAR) == 0)
            .then(|| prev.lookup_oid(&prev.head_oid).map(|c| prev.graph_at(c).2))
            .flatten()
    };
    let (walk_oids, mut missing) = existing
        .as_ref()
        .filter(|_| cg_ok)
        .and_then(|prev| {
            if hd == prev.head_oid && prev.head_walk_len > 0 {
                return Some((prev.main_walk_oids(), Vec::new()));
            }
            if let Some(in_mem) = prev.try_in_memory_linear_walk(&hd) {
                return Some((in_mem, Vec::new()));
            }
            let mut ff = try_linear_fast_forward(&odb, hd, prev.head_oid, min_ff_ts(prev))?;
            let m = collect_missing_unique(Some(prev), &ff);
            ff.extend(prev.main_walk_oids());
            Some((ff, m))
        })
        .or_else(|| {
            let hex = hex_oid(&hd);
            let w = git_walk_oids(git_bin, global_args, &repo.work_base, |cmd| {
                cmd.args(["-c", "log.showSignature=false", "log", "--no-notes", "--no-color"]);
                cmd.args(["--no-decorate", "--format=%H", &*hex, "--"]);
            })?;
            let m = collect_missing_unique(existing.as_ref(), &w);
            Some((w, m))
        })?;
    if walk_oids.is_empty()
        || history_overridden_loose(common)
        || (!repo.cfg.is_reftable && PackedRefsCache::load(common).has_prefix(b"refs/replace/"))
        || compute_shallow_fingerprint(common) != Some(shallow_fp)
    {
        return None;
    }

    // Compact `.zgidx` automatically when GC prunes `prev.head_oid` and orphans >25% AND >2,048
    // unreachable commits in a primary-worktree index.
    if !linked_wt
        && !repo.git_dir.join("BISECT_START").exists()
        && let Some(ref prev) = existing
        && prev.num_commits > 4_096
        && walk_oids.len().saturating_add(2_048) < (prev.num_commits * 3) / 4
        && !commit_obj_alive(&odb, &prev.head_oid)
    {
        (existing, cg_ok, missing) = (None, false, collect_missing_unique(None, &walk_oids));
    }

    let mut extra_tips = unindexed_commit_ref_tips(repo, &odb, existing.as_ref(), Some(&hd));
    if !extra_tips.is_empty() {
        let pre_seen: HashSet<Oid20> = missing.iter().copied().collect();
        extra_tips.retain(|t| !pre_seen.contains(t));
        let prev_hd = existing.as_ref().map(|p| p.head_oid).filter(|o| commit_obj_alive(&odb, o));
        if !extra_tips.is_empty()
            && let Some(extra) = git_walk_oids(git_bin, global_args, &repo.work_base, |cmd| {
                cmd.args(["rev-list", "--max-count=65536"]);
                for tip in &extra_tips {
                    cmd.arg(hex_oid(tip));
                }
                cmd.arg("--not").arg(hex_oid(&hd));
                if let Some(ph) = prev_hd.filter(|&o| o != ZERO_OID && o != hd) {
                    cmd.arg(hex_oid(&ph));
                }
                cmd.arg("--");
            })
        {
            extend_missing_unique(&mut missing, existing.as_ref(), extra);
        }
    }

    if missing.is_empty() {
        if existing.as_ref().is_some_and(|p| p.cg_fp == cg_fp) {
            return finalize_walk(repo, existing?, &hd, &walk_oids, lock, None);
        }
        if cg_ok
            && let Some(ref prev) = existing
            && prev.shallow_fp == shallow_fp
            && let Some(tmp) = stage_cg_fp_refresh_only(&cp, prev, cg_fp, odb.has_commit_graph())
        {
            drop(existing);
            let idx = install_staged_index(&tmp, &cp, common)?;
            return finalize_walk(repo, idx, &hd, &walk_oids, lock, None);
        }
    }

    let (main_head, main_walk) = match (&existing, linked_wt) {
        (Some(prev), true) => cg_ok
            .then(|| {
                let ch = resolve_worktree_head_raw(common, common, &repo.packed_refs)
                    .filter(|&ch| ch != ZERO_OID && ch != prev.head_oid)?;
                let mut ff = try_linear_fast_forward(&odb, ch, prev.head_oid, min_ff_ts(prev))?;
                extend_missing_unique(&mut missing, Some(prev), ff.iter().copied());
                ff.extend(prev.main_walk_oids());
                Some((ch, ff))
            })
            .flatten()
            .unwrap_or_else(|| (prev.head_oid, prev.main_walk_oids())),
        (Some(prev), false)
            if cg_ok
                && hd != prev.head_oid
                && repo.git_dir.join("BISECT_START").exists()
                && prev.lookup_oid(&hd).is_some() =>
        {
            (prev.head_oid, prev.main_walk_oids())
        }
        _ => (hd, walk_oids.clone()),
    };
    let tmp = stage_with_retry(
        (&cp, common),
        existing.as_ref(),
        (&missing, &main_walk, &main_head),
        (&odb, cg_fp, shallow_fp),
    )?;
    drop(existing);
    let reopened = install_staged_index(&tmp, &cp, common)?;
    finalize_walk(repo, reopened, &hd, &walk_oids, lock, Some(parent_dir))
}

fn prev_has_pruned_commit(prev: &MappedIndex, odb: &GitOdb) -> bool {
    !prev.ensure_core_verified()
        || (0..prev.num_commits).any(|cid| !commit_obj_alive(odb, &prev.oid_at(cid)))
}

pub(super) fn prev_timestamps_and_parents_unchanged(prev: &MappedIndex, odb: &GitOdb) -> bool {
    if !prev.ensure_core_verified() {
        return false;
    }
    let (has_cg_now, had_cg_prev) =
        (odb.has_commit_graph(), (prev.repo_flags & REPO_FLAG_HAD_COMMIT_GRAPH) != 0);
    if !has_cg_now && !had_cg_prev {
        return !(0..prev.num_commits).any(|cid| {
            let (op0, op1, _) = prev.graph_at(cid);
            has_unindexed_parent_edge(op0, op1)
        }) && !prev_has_pruned_commit(prev, odb);
    }
    let mut uncovered = 0usize;
    for cid in 0..prev.num_commits {
        let (op0, op1, ots) = prev.graph_at(cid);
        if has_unindexed_parent_edge(op0, op1) {
            return false;
        }
        let oid = prev.oid_at(cid);
        if !has_cg_now || !odb.is_in_commit_graph(&oid) {
            uncovered += 1;
            if uncovered > 2048 {
                return false;
            }
        }
        if odb.read_commit_meta_only(&oid).is_none_or(|m| m.commit_time.min(TS34_MASK) != ots) {
            return false;
        }
    }
    true
}

fn stage_cg_fp_refresh_only(
    cp: &Path,
    prev: &MappedIndex,
    cg_fp: u32,
    has_cg: bool,
) -> Option<PathBuf> {
    if prev.mmap.len() < HEADER_LEN {
        return None;
    }
    let rflags = if has_cg {
        prev.repo_flags | REPO_FLAG_HAD_COMMIT_GRAPH
    } else {
        prev.repo_flags & !REPO_FLAG_HAD_COMMIT_GRAPH
    };
    let hdr = encode_zgidx_header(
        &prev.secret,
        (prev.num_commits, prev.head_walk_len, prev.bitset_words_len),
        &prev.head_oid,
        (prev.core_tag, prev.words_tag),
        (cg_fp, rflags, prev.shallow_fp),
    );
    let (mut src, (mut f, tmp)) = (open_private_ro(cp)?, open_private_temp(cp, "zgidx").ok()?);
    let cloned = try_ficlone(&mut src, &mut f);
    let copied = cloned || std::io::copy(&mut src, &mut f).ok() == Some(prev.mmap.len() as u64);
    let ok = copied
        && (!cloned || f.metadata().ok().is_some_and(|m| m.len() == prev.mmap.len() as u64))
        && write_all_at_file(&f, &hdr, 0).is_ok()
        && sync_if_background(&f).is_ok();
    drop((src, f));
    if !ok {
        let _ = fs::remove_file(&tmp);
    }
    ok.then_some(tmp)
}

pub fn ensure_oids_indexed(
    repo: &RepoContext,
    current: MappedIndex,
    walked: &[Oid20],
) -> Option<MappedIndex> {
    let (s_probe, s_fl, s_ts) = (
        current.meta_probe.clone(),
        (
            current.rename_warn_mask,
            current.copy_detection,
            current.meta_icase,
            current.exclude_merges,
            current.only_merges,
        ),
        (current.min_commit_ts, current.max_commit_ts),
    );
    let restore = |m: &mut MappedIndex| {
        m.meta_probe.clone_from(&s_probe);
        (m.rename_warn_mask, m.copy_detection, m.meta_icase, m.exclude_merges, m.only_merges) =
            s_fl;
        (m.min_commit_ts, m.max_commit_ts) = s_ts;
    };
    let inline_cap = if (current.repo_flags & REPO_FLAG_HAD_COMMIT_GRAPH) != 0 { 256 } else { 64 };
    if collect_missing_unique(Some(&current), walked).len() <= inline_cap {
        return Some(current);
    }
    let Some(cp) = repo.cache_path() else { return Some(current) };
    let Ok(lock) = open_private_rw(&cp.with_extension("zgidx.lock"), false) else {
        return Some(current);
    };
    if lock.try_lock().is_err() {
        return Some(current);
    }
    let common = &repo.common_git_dir;
    let odb = GitOdb::open_with_verified_fp(common, Some(current.cg_fp))?;
    let (cg_fp, shallow_fp) =
        (odb.commit_graph_fingerprint()?, compute_shallow_fingerprint(common)?);
    let matches_fp =
        |m: &MappedIndex| m.cg_fp == cg_fp && m.shallow_fp == shallow_fp && m.verify_words();
    let mut latest = match MappedIndex::open(&cp).filter(matches_fp) {
        Some(m) => {
            drop(current);
            m
        }
        None if matches_fp(&current) => current,
        None => return None,
    };
    restore(&mut latest);
    let missing = collect_missing_unique(Some(&latest), walked);
    if missing.is_empty() {
        return Some(latest);
    }
    let (main_walk, head_oid) = (latest.main_walk_oids(), latest.head_oid);
    let tmp = stage_with_retry(
        (&cp, common),
        Some(&latest),
        (&missing, &main_walk, &head_oid),
        (&odb, cg_fp, shallow_fp),
    )?;
    drop(latest);
    let mut reopened = install_staged_index(&tmp, &cp, common)?;
    drop(lock);
    restore(&mut reopened);
    Some(reopened)
}

fn walk_linear_p0_until(
    odb: &GitOdb,
    mut cur: Oid20,
    max_steps: usize,
    mut stop: impl FnMut(&Oid20, usize) -> Option<bool>,
    mut check_ts: impl FnMut(u64) -> bool,
) -> Option<(Vec<Oid20>, Oid20)> {
    let mut chain = Vec::new();
    for step in 0..=max_steps {
        if stop(&cur, chain.len())? {
            return Some((chain, cur));
        }
        if step == max_steps {
            return None;
        }
        let meta = odb.read_commit_meta_only(&cur)?;
        if meta.p1.is_some() || meta.extra_parents || !check_ts(meta.commit_time) {
            return None;
        }
        chain.push(cur);
        cur = meta.p0?;
    }
    None
}

pub(super) fn pending_head_tips_for_index(
    repo: &RepoContext,
    m: &MappedIndex,
    head: &Oid20,
) -> Option<(Vec<Oid20>, Oid20)> {
    if m.cg_fp != repo.cached_odb_meta_fp()?
        || m.shallow_fp != repo.cached_shallow_fp()?
        || m.lookup_oid(head).is_some()
    {
        return None;
    }
    let odb = GitOdb::open_fast(&repo.common_git_dir)?;
    let max_p = if odb.has_commit_graph() { 256 } else { 64 };
    let prev_ts = std::cell::Cell::new(u64::MAX);
    walk_linear_p0_until(
        &odb,
        *head,
        max_p,
        |cur, len| match m.lookup_oid(cur) {
            Some(c) => (len > 0 && prev_ts.get() >= m.graph_at(c).2).then_some(true),
            None => Some(false),
        },
        |ts| {
            let ok = ts <= TS34_MASK && ts <= prev_ts.get();
            prev_ts.set(ts);
            ok
        },
    )
}

pub fn open_pending_head_window(
    repo: &RepoContext,
    head: &Oid20,
) -> Option<(Vec<Oid20>, Oid20, MappedIndex)> {
    if repo.cfg.index_off || repo.cfg.passthrough_only {
        return None;
    }
    let m = MappedIndex::open(&repo.cache_path()?)?;
    let (chain, base_oid) = pending_head_tips_for_index(repo, &m, head)?;
    Some((chain, base_oid, m))
}

fn try_linear_fast_forward(
    odb: &GitOdb,
    cur: Oid20,
    target: Oid20,
    min_ts: Option<u64>,
) -> Option<Vec<Oid20>> {
    let ok_ts = |ts| min_ts.is_none_or(|lo| ts >= lo);
    (target != ZERO_OID)
        .then(|| walk_linear_p0_until(odb, cur, 1_000_000, |c, _| Some(*c == target), ok_ts))?
        .map(|(chain, _)| chain)
}

fn unindexed_commit_ref_tips(
    repo: &RepoContext,
    odb: &GitOdb,
    prev: Option<&MappedIndex>,
    skip_head: Option<&Oid20>,
) -> Vec<Oid20> {
    let (mut out, mut seen, common) = (Vec::new(), HashSet::new(), &repo.common_git_dir);
    let fresh =
        |o: &Oid20| skip_head != Some(o) && !prev.is_some_and(|p| p.lookup_oid(o).is_some());
    let mut push_tip = |raw: Oid20| {
        if raw != ZERO_OID
            && fresh(&raw)
            && let Some(peeled) = odb.peel_any_tag(&raw).filter(fresh)
            && seen.insert(peeled)
            && odb.read_commit(&peeled).is_some()
        {
            out.push(peeled);
        }
    };
    if let Some(ch) = resolve_worktree_head_raw(common, common, &repo.packed_refs) {
        push_tip(ch);
    }
    for sub in ["heads/main", "heads/master", "remotes/origin/main", "remotes/origin/master"] {
        if let Ok(Some(oid)) = repo.resolve_exact_ref_unpeeled(&format!("refs/{sub}")) {
            push_tip(oid);
        }
    }
    if let Some(refs) = repo.list_refs_under_prefix("refs/").filter(|r| r.len() <= 512) {
        for (name, raw_oid) in refs {
            if !["refs/bisect/", "refs/rewritten/", "refs/worktree/"]
                .iter()
                .any(|p| name.starts_with(p))
            {
                push_tip(raw_oid);
            }
        }
    }
    let mut wt_checked = 0usize;
    let _ = for_each_other_worktree_head(repo, false, |hd| {
        if wt_checked < 64 {
            wt_checked += 1;
            push_tip(hd);
        }
        Some(())
    });
    out
}

fn git_walk_oids(
    git_bin: &Path,
    global_args: &[OsString],
    work_base: &Path,
    setup: impl FnOnce(&mut Command),
) -> Option<Vec<Oid20>> {
    let mut cmd = Command::new(git_bin);
    apply_git_context(&mut cmd, global_args, work_base);
    cmd.arg("--no-pager");
    setup(&mut cmd);
    crate::guard::configure_child_pre_exec(&mut cmd, false, false);
    let mut child =
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut reader = BufReader::with_capacity(65_536, child.stdout.take()?);
    let (mut line, mut out) = (Vec::with_capacity(64), Vec::new());
    while reader.read_until(b'\n', &mut line).ok()? > 0 {
        let s = line.strip_suffix(b"\n").unwrap_or(&line);
        if let Some(oid) = parse_hex_oid(s.strip_suffix(b"\r").unwrap_or(s)) {
            out.push(oid);
        }
        line.clear();
    }
    child.wait().ok()?.success().then_some(out)
}

fn bsearch_oid_table(oids_bytes: &[u8], num_commits: usize, target: &Oid20) -> Option<u32> {
    let (mut l, mut r) = (0usize, num_commits);
    while l < r {
        let m = l + (r - l) / 2;
        match oids_bytes[m * 20..m * 20 + 20].cmp(target) {
            Ordering::Less => l = m + 1,
            Ordering::Greater => r = m,
            Ordering::Equal => return u32::try_from(m).ok(),
        }
    }
    None
}

#[inline]
fn remap_parent_cid(raw: u32, prev_to_new: &[u32]) -> Option<u32> {
    let cid = raw & !PARENT_UNINDEXED_BIT;
    let mapped = if cid == NONE_CID { NONE_CID } else { *prev_to_new.get(cid as usize)? };
    Some(mapped | (raw & PARENT_UNINDEXED_BIT))
}

#[inline]
fn emit_words_block(
    bw: &mut BufWriter<File>,
    tags: &mut Vec<u64>,
    secret: &[u8; 32],
    le_words: &[u64],
) -> Option<()> {
    let bytes =
        unsafe { std::slice::from_raw_parts(le_words.as_ptr() as *const u8, le_words.len() * 8) };
    tags.push(keyed_fast_hash64(secret, bytes));
    bw.write_all(bytes).ok()
}

struct BlockWordsWriter {
    bw: BufWriter<File>,
    secret: [u8; 32],
    buf: Vec<u64>,
    block_tags: Vec<u64>,
    total_words: usize,
}

impl BlockWordsWriter {
    fn new(inner: File, secret: [u8; 32]) -> Self {
        Self {
            bw: BufWriter::with_capacity(262_144, inner),
            secret,
            buf: Vec::with_capacity(WORDS_BLOCK_U64),
            block_tags: Vec::new(),
            total_words: 0,
        }
    }

    fn push_words(&mut self, slice: &[u64], raw_is_le: bool) -> Option<()> {
        self.total_words = self.total_words.checked_add(slice.len())?;
        let mut idx = 0usize;
        while idx < slice.len() {
            if self.buf.is_empty()
                && (cfg!(target_endian = "little") || raw_is_le)
                && slice.len() - idx >= WORDS_BLOCK_U64
            {
                let blk = &slice[idx..idx + WORDS_BLOCK_U64];
                emit_words_block(&mut self.bw, &mut self.block_tags, &self.secret, blk)?;
                idx += WORDS_BLOCK_U64;
                continue;
            }
            let take = (WORDS_BLOCK_U64 - self.buf.len()).min(slice.len() - idx);
            #[cfg(target_endian = "little")]
            {
                let _ = raw_is_le;
                self.buf.extend_from_slice(&slice[idx..idx + take]);
            }
            #[cfg(not(target_endian = "little"))]
            for &w in &slice[idx..idx + take] {
                self.buf.push(if raw_is_le { w } else { w.to_le() });
            }
            idx += take;
            if self.buf.len() == WORDS_BLOCK_U64 {
                emit_words_block(&mut self.bw, &mut self.block_tags, &self.secret, &self.buf)?;
                self.buf.clear();
            }
        }
        Some(())
    }

    fn finish(mut self) -> Option<(File, Vec<u64>, usize)> {
        if !self.buf.is_empty() {
            emit_words_block(&mut self.bw, &mut self.block_tags, &self.secret, &self.buf)?;
            self.buf.clear();
        }
        self.bw.flush().ok()?;
        Some((self.bw.into_inner().ok()?, self.block_tags, self.total_words))
    }
}

fn build_commit_batches(
    odb: &GitOdb,
    (oids, allow_missing, chunk_sz): (&[Oid20], bool, usize),
    (next_idx, abort, missing_obj): (&AtomicUsize, &AtomicBool, &AtomicBool),
    mut emit_batch: impl FnMut(Vec<BuiltCommit>) -> bool,
) {
    while !abort.load(AtomicOrdering::Relaxed) {
        let base = next_idx.fetch_add(chunk_sz, AtomicOrdering::Relaxed);
        if base >= oids.len() {
            break;
        }
        let end = (base + chunk_sz).min(oids.len());
        let (mut batch, mut batch_words, mut send_failed) =
            (Vec::with_capacity(end - base), 0usize, false);
        for &oid in &oids[base..end] {
            if abort.load(AtomicOrdering::Relaxed) {
                break;
            }
            let Some(bc) = build_single_commit_resilient(odb, oid, allow_missing) else {
                missing_obj.store(true, AtomicOrdering::Relaxed);
                abort.store(true, AtomicOrdering::Relaxed);
                break;
            };
            batch_words = batch_words.saturating_add(bc.words.len());
            batch.push(bc);
            if batch_words >= 32_768 {
                if !emit_batch(std::mem::take(&mut batch)) {
                    send_failed = true;
                    break;
                }
                batch_words = 0;
            }
        }
        if send_failed || (!batch.is_empty() && !emit_batch(batch)) {
            break;
        }
    }
    shrink_builder_tls();
}

fn stage_with_retry(
    (cache_path, common): (&Path, &Path),
    prev: Option<&MappedIndex>,
    inputs: (&[Oid20], &[Oid20], &Oid20),
    (odb, cg_fp, shallow_fp): (&GitOdb, u32, u32),
) -> Option<PathBuf> {
    let run_once = |odb_r: &GitOdb, fp: u32, allow_miss: bool| -> Result<PathBuf, bool> {
        if *inputs.2 == ZERO_OID || inputs.1.is_empty() {
            return Err(false);
        }
        let secret = cache_secret_for_file(cache_path).ok_or(false)?;
        let (raw_f, tmp) = open_private_temp(cache_path, "zgidx").map_err(|_| false)?;
        write_into_temp(prev, inputs, (raw_f, secret), (odb_r, fp, shallow_fp, allow_miss))
            .map(|()| tmp.clone())
            .inspect_err(|_| drop(fs::remove_file(&tmp)))
    };
    match run_once(odb, cg_fp, false) {
        Ok(tmp) => Some(tmp),
        Err(true) if compute_shallow_fingerprint(common) == Some(shallow_fp) => {
            let fresh = GitOdb::open(common)?;
            run_once(&fresh, fresh.commit_graph_fingerprint()?, true).ok()
        }
        Err(_) => None,
    }
}

type StreamedWords = (File, Vec<u64>, usize, usize, Vec<StagedCommit>, u32);

fn stream_commit_words(
    prev: Option<&MappedIndex>,
    missing: &[Oid20],
    (raw_f, secret): (File, [u8; 32]),
    (odb, allow_miss): (&GitOdb, bool),
) -> Result<StreamedWords, bool> {
    const CLEAR_MASK: u32 = REPO_FLAG_CLOCK_SKEW
        | REPO_FLAG_HAD_COMMIT_GRAPH
        | REPO_FLAG_MAIN_WALK_LINEAR
        | REPO_FLAG_COMPLETE_DAG;
    let mut writer = BlockWordsWriter::new(raw_f, secret);
    let mut staged = Vec::with_capacity(missing.len());
    let mut repo_flags = prev.map_or(0, |p| p.repo_flags & !CLEAR_MASK)
        | if odb.has_commit_graph() { REPO_FLAG_HAD_COMMIT_GRAPH } else { 0 };

    let (next_idx, abort, missing_obj) =
        (AtomicUsize::new(0), AtomicBool::new(false), AtomicBool::new(false));
    let state = (&next_idx, &abort, &missing_obj);
    let mut write_failed = false;
    let mut consume_batch = |batch: Vec<BuiltCommit>| -> bool {
        for bc in batch {
            let (w_off, nw) = (writer.total_words, bc.words.len());
            if (w_off as u64) >= (1u64 << 32)
                || (nw as u64) >= (1u64 << 19)
                || writer.push_words(&bc.words, false).is_none()
            {
                write_failed = true;
                abort.store(true, AtomicOrdering::Relaxed);
                return false;
            }
            repo_flags |= bc.repo_flag_bits;
            let mw = pack_meta_word(w_off, nw, bc.flags);
            staged.push(StagedCommit(bc.oid, mw, bc.p0, bc.p1, bc.extra_parents, bc.commit_time));
        }
        true
    };

    let (want_workers, swarm_lease) =
        acquire_swarm_worker_budget(scoped_worker_count(missing.len()));
    let spawned = if want_workers <= 1 {
        0
    } else {
        let chunk_sz = (missing.len() / (want_workers * 4)).clamp(BUILD_BATCH_SIZE, 128);
        std::thread::scope(|s| {
            let (tx, rx) = sync_channel::<Vec<BuiltCommit>>(BUILD_CHANNEL_BATCHES);
            let n = (0..want_workers)
                .filter(|_| {
                    let tx_w = tx.clone();
                    let worker = move || {
                        build_commit_batches(odb, (missing, allow_miss, chunk_sz), state, |b| {
                            tx_w.send(b).is_ok()
                        });
                    };
                    std::thread::Builder::new()
                        .stack_size(2 * 1024 * 1024)
                        .spawn_scoped(s, worker)
                        .is_ok()
                })
                .count();
            drop(tx);
            if n > 0 {
                while let Ok(batch) = rx.recv() {
                    if !consume_batch(batch) {
                        break;
                    }
                }
            }
            n
        })
    };
    if spawned == 0 {
        build_commit_batches(
            odb,
            (missing, allow_miss, missing.len().max(1)),
            state,
            consume_batch,
        );
    }
    drop(swarm_lease);
    if missing_obj.load(AtomicOrdering::Relaxed) {
        return Err(true);
    }
    if write_failed || staged.len() != missing.len() {
        return Err(false);
    }
    let prev_word_base = writer.total_words;
    if prev.is_some_and(|p| writer.push_words(p.words_slice(), true).is_none()) {
        return Err(false);
    }
    let (file, block_tags, total_words) = writer.finish().ok_or(false)?;
    u32::try_from(total_words).map_err(|_| false)?;
    Ok((file, block_tags, total_words, prev_word_base, staged, repo_flags))
}

fn compute_dag_generations_and_flags(
    rest_tables: &mut [u8],
    oids_bytes: &[u8],
    g_rel: usize,
    num_commits: usize,
    odb: &GitOdb,
) -> u32 {
    let ts_at = |cid: usize| -> u64 { le_u64(rest_tables, g_rel + cid * 16 + 8) };
    let (mut complete_dag, mut clock_skew) = (true, false);
    for cid in 0..num_commits {
        let s = g_rel + cid * 16;
        let (p0_r, p1_r, cts) =
            (le_u32(rest_tables, s), le_u32(rest_tables, s + 4), le_u64(rest_tables, s + 8));
        complete_dag &= (p0_r & PARENT_UNINDEXED_BIT) == 0 && (p1_r & PARENT_UNINDEXED_BIT) == 0;
        if !clock_skew {
            let p0_skew = (p0_r & PARENT_UNINDEXED_BIT) != 0
                || (p0_r != NONE_CID && ts_at(p0_r as usize) > cts);
            let p1_cid = p1_r & !PARENT_UNINDEXED_BIT;
            clock_skew = cts >= TS34_MASK
                || p0_skew
                || if (p1_r & PARENT_UNINDEXED_BIT) == 0 {
                    p1_cid != NONE_CID && ts_at(p1_cid as usize) > cts
                } else {
                    p1_cid == NONE_CID || {
                        let oid: Oid20 = oids_bytes[cid * 20..cid * 20 + 20].try_into().unwrap();
                        odb.read_all_parents_and_tree(&oid).is_none_or(|(_, ps)| {
                            ps.iter().any(|po| {
                                bsearch_oid_table(oids_bytes, num_commits, po)
                                    .is_none_or(|pc| ts_at(pc as usize) > cts)
                            })
                        })
                    }
                };
        }
    }

    let (mut gens, mut dfs_st) = (vec![0u32; num_commits], vec![0u8; num_commits]);
    let mut dfs_stack: Vec<(usize, bool)> = Vec::with_capacity(1024);
    for root in 0..num_commits {
        if dfs_st[root] != 0 {
            continue;
        }
        dfs_stack.push((root, false));
        while let Some((u, post)) = dfs_stack.pop() {
            let s = g_rel + u * 16;
            let (p0_r, p1_r) = (le_u32(rest_tables, s), le_u32(rest_tables, s + 4));
            if !post {
                if dfs_st[u] != 0 {
                    continue;
                }
                if (p0_r & PARENT_UNINDEXED_BIT) != 0 || (p1_r & PARENT_UNINDEXED_BIT) != 0 {
                    dfs_st[u] = 2;
                    continue;
                }
                dfs_st[u] = 1;
                dfs_stack.push((u, true));
                for p in [p1_r, p0_r] {
                    if p != NONE_CID && (p as usize) < num_commits && dfs_st[p as usize] == 0 {
                        dfs_stack.push((p as usize, false));
                    }
                }
            } else {
                let max_pg =
                    [p0_r, p1_r].into_iter().filter(|&p| p != NONE_CID).try_fold(0u32, |mx, p| {
                        let pc = p as usize;
                        gens.get(pc)
                            .copied()
                            .filter(|&g| dfs_st[pc] == 2 && g > 0)
                            .map(|g| mx.max(g))
                    });
                gens[u] = max_pg.filter(|&m| m < GEN_MAX).map_or(0, |m| m + 1);
                dfs_st[u] = 2;
            }
        }
    }
    for (cid, &g) in gens.iter().enumerate() {
        let s = g_rel + cid * 16 + 8;
        let packed = ((g as u64) << 34) | le_u64(rest_tables, s).min(TS34_MASK);
        rest_tables[s..s + 8].copy_from_slice(&packed.to_le_bytes());
    }
    (if clock_skew { REPO_FLAG_CLOCK_SKEW } else { 0 })
        | (if complete_dag { REPO_FLAG_COMPLETE_DAG } else { 0 })
}

fn write_into_temp(
    prev: Option<&MappedIndex>,
    (missing, head_walk, head_oid): (&[Oid20], &[Oid20], &Oid20),
    (mut raw_f, secret): (File, [u8; 32]),
    (odb, cg_fp, shallow_fp, allow_miss): (&GitOdb, u32, u32, bool),
) -> Result<(), bool> {
    let (refresh_ts, prev_len) =
        (prev.is_some_and(|p| p.cg_fp != cg_fp), prev.map_or(0, |p| p.num_commits));
    let num_commits = prev_len
        .checked_add(missing.len())
        .filter(|&n| n > 0 && n < NONE_CID as usize)
        .ok_or(false)?;

    let (meta_off, graph_off, walk_off, words_off) =
        table_offsets(num_commits, head_walk.len()).ok_or(false)?;
    let table_len = words_off.checked_sub(HEADER_LEN).ok_or(false)?;

    raw_f.seek(SeekFrom::Start(words_off as u64)).map_err(|_| false)?;
    let (mut file, block_tags, total_words, prev_word_base, mut staged, mut repo_flags) =
        stream_commit_words(prev, missing, (raw_f, secret), (odb, allow_miss))?;
    staged.sort_unstable_by_key(|c| c.0);

    let mut tables = vec![0u8; table_len];
    let (oids_part, rest_tables) = tables.split_at_mut(meta_off - HEADER_LEN);
    let mut prev_to_new = vec![NONE_CID; prev_len];
    let mut sources: Vec<Result<usize, usize>> = Vec::with_capacity(num_commits);

    let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
    while i < prev_len || j < staged.len() {
        let take_prev =
            i < prev_len && (j >= staged.len() || prev.unwrap().oid_at(i) < staged[j].0);
        let (oid, mword, src) = if take_prev {
            let p = prev.unwrap();
            let (old_off, nw, fl) = p.meta_at(i);
            let new_off = prev_word_base.checked_add(old_off).ok_or(false)?;
            if (new_off as u64) >= (1u64 << 32)
                || (nw as u64) >= (1u64 << 19)
                || old_off.checked_add(nw).is_none_or(|e| e > p.bitset_words_len)
            {
                return Err(false);
            }
            prev_to_new[i] = k as u32;
            i += 1;
            (p.oid_at(i - 1), pack_meta_word(new_off, nw, fl), Ok(i - 1))
        } else {
            let c = &staged[j];
            if i < prev_len && prev.unwrap().oid_at(i) == c.0 {
                return Err(false);
            }
            j += 1;
            (c.0, c.1, Err(j - 1))
        };
        oids_part[k * 20..k * 20 + 20].copy_from_slice(&oid);
        rest_tables[k * 8..k * 8 + 8].copy_from_slice(&mword.to_le_bytes());
        sources.push(src);
        k += 1;
    }
    if k != num_commits {
        return Err(false);
    }

    let oids_bytes = &oids_part[..num_commits * 20];
    let head_walk_indices = head_walk
        .iter()
        .map(|t| bsearch_oid_table(oids_bytes, num_commits, t))
        .collect::<Option<Vec<u32>>>()
        .ok_or(false)?;

    let g_rel = graph_off - meta_off;
    let encode_parents = |p0: Option<Oid20>, p1: Option<Oid20>, extra: bool| -> (u32, u32) {
        let res = |po: Option<Oid20>| match po {
            None => NONE_CID,
            Some(ref o) => bsearch_oid_table(oids_bytes, num_commits, o)
                .unwrap_or(PARENT_UNINDEXED_BIT | NONE_CID),
        };
        (res(p0), res(p1) | if extra { PARENT_UNINDEXED_BIT } else { 0 })
    };
    let rmap = |r: u32| remap_parent_cid(r, &prev_to_new).ok_or(false);
    for (idx, &src) in sources.iter().enumerate() {
        let (p0_raw, p1_raw, ts) = match src {
            Ok(old_cid) => {
                let p = prev.unwrap();
                let (op0, op1, ots) = p.graph_at(old_cid);
                if (refresh_ts || has_unindexed_parent_edge(op0, op1))
                    && let Some(m) = odb.read_commit_meta_only(&p.oid_at(old_cid))
                {
                    let (r0, r1) = encode_parents(m.p0, m.p1, m.extra_parents);
                    (r0, r1, m.commit_time)
                } else {
                    (rmap(op0)?, rmap(op1)?, ots)
                }
            }
            Err(bi) => {
                let StagedCommit(_, _, p0, p1, extra, cts) = staged[bi];
                let (r0, r1) = encode_parents(p0, p1, extra);
                (r0, r1, cts)
            }
        };
        let gs = g_rel + idx * 16;
        rest_tables[gs..gs + 4].copy_from_slice(&p0_raw.to_le_bytes());
        rest_tables[gs + 4..gs + 8].copy_from_slice(&p1_raw.to_le_bytes());
        rest_tables[gs + 8..gs + 16].copy_from_slice(&ts.to_le_bytes());
    }
    drop((sources, prev_to_new, staged));

    repo_flags |=
        compute_dag_generations_and_flags(rest_tables, oids_bytes, g_rel, num_commits, odb);

    let (head_walk_len, w_rel) = (head_walk_indices.len(), walk_off - meta_off);
    let mut main_linear = head_walk_len > 0;
    for (pos, &cid) in head_walk_indices.iter().enumerate() {
        let s = w_rel + pos * 4;
        rest_tables[s..s + 4].copy_from_slice(&cid.to_le_bytes());
        if main_linear {
            let gs = g_rel + (cid as usize) * 16;
            let exp_p0 = head_walk_indices.get(pos + 1).copied().unwrap_or(NONE_CID);
            main_linear &=
                le_u32(rest_tables, gs + 4) == NONE_CID && le_u32(rest_tables, gs) == exp_p0;
        }
    }
    repo_flags |= if main_linear { REPO_FLAG_MAIN_WALK_LINEAR } else { 0 };
    drop(head_walk_indices);

    let (ctags, core_tag) = hash_u64_tags(
        &secret,
        tables.chunks(CORE_BLOCK_BYTES).map(|c| keyed_fast_hash64(&secret, c)),
    );
    let (btags, words_tag) = hash_u64_tags(&secret, block_tags.into_iter());
    file.write_all(&ctags).and_then(|()| file.write_all(&btags)).map_err(|_| false)?;
    let header = encode_zgidx_header(
        &secret,
        (num_commits, head_walk_len, total_words),
        head_oid,
        (core_tag, words_tag),
        (cg_fp, repo_flags, shallow_fp),
    );
    file.seek(SeekFrom::Start(0)).map_err(|_| false)?;
    file.write_all(&header).and_then(|()| file.write_all(&tables)).map_err(|_| false)?;
    sync_if_background(&file).map_err(|_| false)
}
