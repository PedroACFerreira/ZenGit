//! Multi-core streaming `ZGITIDX1` builder (`BlockWordsWriter`, `stream_build_and_write_index`),
//! incremental `load_or_update_index`, `ensure_oids_indexed`, and `open_pending_head_window`.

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
    time::{Duration, Instant},
};

use crate::{
    auth::{HeaderTagFields, cache_secret_for_file, keyed_fast_hash64, keyed_header_tag},
    odb::{GitOdb, Oid20, ZERO_OID, compute_shallow_fingerprint, hex_oid, parse_hex_oid},
    sys::{
        atomic_replace_file, create_private_dir_all, le_u32, le_u64, open_private_ro,
        open_private_rw, open_private_temp, sync_if_background, write_all_at_file,
    },
};

use super::{
    BUILD_BATCH_SIZE, BUILD_CHANNEL_BATCHES, FORMAT_VERSION, HEADER_LEN, MAGIC, MappedIndex,
    NONE_CID, PARENT_UNINDEXED_BIT, REPO_FLAG_CLOCK_SKEW, REPO_FLAG_COMPLETE_DAG,
    REPO_FLAG_HAD_COMMIT_GRAPH, REPO_FLAG_MAIN_WALK_LINEAR, RepoContext, WORDS_BLOCK_U64,
    cache::{
        enforce_cache_budget_throttled, sweep_stale_cache_temps, write_repo_meta_sidecar,
        write_worktree_walk_sidecar,
    },
    extract::{BuiltCommit, build_single_commit_resilient, shrink_builder_tls},
    probe::CompiledProbe,
    refs::{PackedRefsCache, for_each_other_worktree_head, resolve_worktree_head_raw},
    repo::{apply_git_context, history_overridden_loose},
};

#[derive(Clone, Copy)]
struct BuiltCommitMeta {
    oid: Oid20,
    flags: u16,
    p0: Option<Oid20>,
    p1: Option<Oid20>,
    extra_parents: bool,
    commit_time: u64,
    w_off: usize,
    nw: usize,
}

enum StreamBuildOutcome {
    Staged(PathBuf),
    MissingObject,
    Failed,
}

static ACTIVE_WARM_REPOS: AtomicUsize = AtomicUsize::new(1);

pub(crate) fn set_active_warm_repos(n: usize) {
    ACTIVE_WARM_REPOS.store(n.max(1), AtomicOrdering::Relaxed);
}

fn scoped_worker_count(total_missing: usize) -> usize {
    if total_missing <= 24 {
        return 1;
    }
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let outer = ACTIVE_WARM_REPOS.load(AtomicOrdering::Relaxed).max(1);
    let max_t = if env::var_os("ZGIT_AUTOWARM_CHILD").is_some() {
        4
    } else {
        (cores / (2 * outer)).clamp(1, 8)
    };
    total_missing.div_ceil(16).clamp(1, max_t)
}

fn unique_walk_ordered<F: FnMut(&Oid20) -> bool>(walked: &[Oid20], mut keep: F) -> Vec<Oid20> {
    if walked.len() <= 64 {
        let mut out = Vec::new();
        for o in walked {
            if keep(o) && !out.contains(o) {
                out.push(*o);
            }
        }
        return out;
    }
    let mut sorted: Vec<Oid20> = walked.iter().copied().filter(|o| keep(o)).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut emitted = vec![false; sorted.len()];
    let mut out = Vec::with_capacity(sorted.len());
    for o in walked {
        if let Ok(p) = sorted.binary_search(o)
            && !emitted[p]
        {
            emitted[p] = true;
            out.push(*o);
        }
    }
    out
}

fn try_lock_bounded(file: &File, timeout: Duration) -> bool {
    let dl = Instant::now() + timeout;
    loop {
        if file.try_lock().is_ok() {
            return true;
        }
        if Instant::now() >= dl {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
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
    let head_oid = repo.head_oid.filter(|&h| h != ZERO_OID)?;
    let cache_path = repo.cache_path()?;
    let mut initial_open = MappedIndex::open(&cache_path);
    let prev_fp = initial_open.as_ref().map(|m| m.cg_fp);
    let odb = GitOdb::open_with_verified_fp(&repo.common_git_dir, prev_fp)?;
    let cg_fp = odb.commit_graph_fingerprint()?;
    let shallow_fp = compute_shallow_fingerprint(&repo.common_git_dir)?;
    let is_autowarm_child = env::var_os("ZGIT_AUTOWARM_CHILD").is_some();
    let check_valid = |m: &MappedIndex| -> bool {
        m.cg_fp == cg_fp
            && m.shallow_fp == shallow_fp
            && m.has_current_walk(repo, &head_oid)
            && (!is_autowarm_child
                || unindexed_commit_ref_tips(repo, &odb, Some(m), None).is_empty())
            && m.ensure_core_verified()
            && m.ensure_btags_verified()
            && !m.has_corrupt_block()
    };

    if !force_rebuild
        && let Some(m) = initial_open.take()
        && check_valid(&m)
    {
        return Some(m);
    }
    drop(initial_open);

    let parent_dir = cache_path.parent()?;
    create_private_dir_all(parent_dir).ok()?;
    sweep_stale_cache_temps(parent_dir);

    let lock_file = open_private_rw(&cache_path.with_extension("zgidx.lock"), false).ok()?;
    let wait = if force_rebuild {
        Duration::from_secs(5)
    } else {
        Duration::from_millis(200)
    };
    if !try_lock_bounded(&lock_file, wait) {
        return MappedIndex::open(&cache_path).filter(check_valid);
    }
    let mut existing = if !force_rebuild {
        if let Some(m) = MappedIndex::open(&cache_path)
            .filter(|m| m.shallow_fp == shallow_fp && m.verify_words())
        {
            if m.cg_fp == cg_fp
                && m.has_current_walk(repo, &head_oid)
                && (!is_autowarm_child
                    || unindexed_commit_ref_tips(repo, &odb, Some(&m), None).is_empty())
            {
                return Some(m);
            }
            Some(m)
        } else {
            None
        }
    } else {
        None
    };
    let linked_wt = repo.git_dir != repo.common_git_dir;
    let mut cg_unchanged_or_verified = existing.as_ref().is_some_and(|prev| {
        prev.cg_fp == cg_fp || prev_timestamps_and_parents_unchanged(prev, &odb)
    });
    if !cg_unchanged_or_verified
        && let Some(ref prev) = existing
        && prev_has_pruned_commit(prev, &odb)
    {
        existing = None;
    }

    let (walk_oids, mut missing) = match &existing {
        Some(prev)
            if head_oid == prev.head_oid && prev.head_walk_len > 0 && cg_unchanged_or_verified =>
        {
            (prev.main_walk_oids(), Vec::new())
        }
        Some(prev) if cg_unchanged_or_verified => {
            let min_ff_ts = ((prev.repo_flags & REPO_FLAG_MAIN_WALK_LINEAR) == 0)
                .then(|| prev.lookup_oid(&prev.head_oid).map(|c| prev.graph_at(c).2))
                .flatten();
            if let Some(in_mem) = prev.try_in_memory_linear_walk(&head_oid) {
                (in_mem, Vec::new())
            } else if let Some(mut ff) =
                try_linear_fast_forward(&odb, head_oid, prev.head_oid, min_ff_ts, 1_000_000)
            {
                let m = unique_walk_ordered(&ff, |o| prev.lookup_oid(o).is_none());
                ff.extend(prev.main_walk_oids());
                (ff, m)
            } else {
                let w = walk_exact_oid(git_bin, global_args, &repo.work_base, &head_oid)?;
                let m = unique_walk_ordered(&w, |o| prev.lookup_oid(o).is_none());
                (w, m)
            }
        }
        Some(prev) => {
            let w = walk_exact_oid(git_bin, global_args, &repo.work_base, &head_oid)?;
            let m = unique_walk_ordered(&w, |o| prev.lookup_oid(o).is_none());
            (w, m)
        }
        None => {
            let w = walk_exact_oid(git_bin, global_args, &repo.work_base, &head_oid)?;
            let m = unique_walk_ordered(&w, |_| true);
            (w, m)
        }
    };
    if walk_oids.is_empty()
        || history_overridden_loose(&repo.common_git_dir)
        || (!repo.cfg.is_reftable
            && PackedRefsCache::load(&repo.common_git_dir).has_prefix(b"refs/replace/"))
        || compute_shallow_fingerprint(&repo.common_git_dir) != Some(shallow_fp)
    {
        return None;
    }

    // Compact `.zgidx` automatically after a repo history rewrite + GC prunes `prev.head_oid`
    // and orphans >25% AND >2,048 unreachable commits in a primary-worktree index (never
    // triggered on an orphan branch like `gh-pages` or tag checkout while `prev.head_oid` lives).
    if !linked_wt
        && !repo.git_dir.join("BISECT_START").exists()
        && let Some(ref prev) = existing
        && prev.num_commits > 4_096
        && walk_oids.len().saturating_add(2_048) < (prev.num_commits * 3) / 4
        && !odb.is_in_commit_graph(&prev.head_oid)
        && odb.read_object_header_info(&prev.head_oid).is_none()
    {
        existing = None;
        cg_unchanged_or_verified = false;
        missing = unique_walk_ordered(&walk_oids, |_| true);
    }

    let mut extra_tips = unindexed_commit_ref_tips(repo, &odb, existing.as_ref(), Some(&head_oid));
    if !extra_tips.is_empty() {
        let mut seen_missing: HashSet<Oid20> = missing.iter().copied().collect();
        extra_tips.retain(|t| !seen_missing.contains(t));
        let valid_prev_head = existing
            .as_ref()
            .map(|p| p.head_oid)
            .filter(|o| odb.is_in_commit_graph(o) || odb.read_object_header_info(o).is_some());
        if !extra_tips.is_empty()
            && let Some(extra_oids) = walk_unindexed_ref_tips(
                git_bin,
                global_args,
                &repo.work_base,
                &extra_tips,
                &head_oid,
                valid_prev_head.as_ref(),
            )
        {
            for oid in extra_oids {
                if existing
                    .as_ref()
                    .is_none_or(|p| p.lookup_oid(&oid).is_none())
                    && seen_missing.insert(oid)
                {
                    missing.push(oid);
                }
            }
        }
    }

    if missing.is_empty()
        && existing.as_ref().is_some_and(|p| p.cg_fp == cg_fp)
        && let Some(mut prev) = existing
    {
        if head_oid != prev.head_oid && !prev.has_current_walk(repo, &head_oid) {
            write_worktree_walk_sidecar(repo, &prev, &head_oid, &walk_oids)?;
            let _ = prev.wt_walk_cache.take();
        }
        drop(lock_file);
        return prev.has_current_walk(repo, &head_oid).then_some(prev);
    }

    if missing.is_empty()
        && cg_unchanged_or_verified
        && let Some(ref prev) = existing
        && prev.shallow_fp == shallow_fp
        && let Some(staged_tmp) =
            stage_cg_fp_refresh_only(&cache_path, prev, cg_fp, odb.has_commit_graph())
    {
        drop(existing);
        if atomic_replace_file(&staged_tmp, &cache_path).is_err() {
            let _ = fs::remove_file(&staged_tmp);
            return None;
        }
        write_repo_meta_sidecar(&cache_path, &repo.common_git_dir);
        let mut reopened = MappedIndex::open(&cache_path)?;
        if head_oid != reopened.head_oid && !reopened.has_current_walk(repo, &head_oid) {
            write_worktree_walk_sidecar(repo, &reopened, &head_oid, &walk_oids)?;
            let _ = reopened.wt_walk_cache.take();
        }
        drop(lock_file);
        return reopened
            .has_current_walk(repo, &head_oid)
            .then_some(reopened);
    }

    let (main_head, main_walk) = match (&existing, linked_wt) {
        (Some(prev), true) => {
            // If `main` (`common_git_dir/HEAD`) fast-forwarded linearly while agents are running
            // in linked worktrees, advance `(main_head, main_walk)` seamlessly!
            let min_ff_ts = ((prev.repo_flags & REPO_FLAG_MAIN_WALK_LINEAR) == 0)
                .then(|| prev.lookup_oid(&prev.head_oid).map(|c| prev.graph_at(c).2))
                .flatten();
            if cg_unchanged_or_verified
                && let Some(ch) = resolve_worktree_head_raw(
                    &repo.common_git_dir,
                    &repo.common_git_dir,
                    &repo.packed_refs,
                )
                && ch != ZERO_OID
                && ch != prev.head_oid
                && let Some(mut trunk_ff) =
                    try_linear_fast_forward(&odb, ch, prev.head_oid, min_ff_ts, 1_000_000)
            {
                let mut seen_missing: HashSet<Oid20> = missing.iter().copied().collect();
                for &oid in &trunk_ff {
                    if prev.lookup_oid(&oid).is_none() && seen_missing.insert(oid) {
                        missing.push(oid);
                    }
                }
                trunk_ff.extend(prev.main_walk_oids());
                (ch, trunk_ff)
            } else {
                (prev.head_oid, prev.main_walk_oids())
            }
        }
        (Some(prev), false)
            if cg_unchanged_or_verified
                && head_oid != prev.head_oid
                && repo.git_dir.join("BISECT_START").exists()
                && prev.lookup_oid(&head_oid).is_some() =>
        {
            (prev.head_oid, prev.main_walk_oids())
        }
        _ => (head_oid, walk_oids.clone()),
    };
    let staged_tmp = stage_index_with_retry(
        (&cache_path, &repo.common_git_dir),
        existing.as_ref(),
        &missing,
        &main_walk,
        &main_head,
        (cg_fp, shallow_fp),
        &odb,
    )?;
    drop(existing);
    if atomic_replace_file(&staged_tmp, &cache_path).is_err() {
        let _ = fs::remove_file(&staged_tmp);
        return None;
    }
    write_repo_meta_sidecar(&cache_path, &repo.common_git_dir);
    let mut reopened = MappedIndex::open(&cache_path)?;
    if head_oid != reopened.head_oid && !reopened.has_current_walk(repo, &head_oid) {
        write_worktree_walk_sidecar(repo, &reopened, &head_oid, &walk_oids)?;
        let _ = reopened.wt_walk_cache.take();
    }
    drop(lock_file);
    enforce_cache_budget_throttled(parent_dir);
    reopened
        .has_current_walk(repo, &head_oid)
        .then_some(reopened)
}

fn prev_has_pruned_commit(prev: &MappedIndex, odb: &GitOdb) -> bool {
    if !prev.ensure_core_verified() {
        return true;
    }
    (0..prev.num_commits).any(|cid| {
        let oid = prev.oid_at(cid);
        !odb.is_in_commit_graph(&oid) && odb.read_object_header_info(&oid).is_none()
    })
}

pub(super) fn prev_timestamps_and_parents_unchanged(prev: &MappedIndex, odb: &GitOdb) -> bool {
    if !prev.ensure_core_verified() {
        return false;
    }
    let has_cg_now = odb.has_commit_graph();
    let had_cg_prev = (prev.repo_flags & REPO_FLAG_HAD_COMMIT_GRAPH) != 0;
    if !has_cg_now && !had_cg_prev {
        for cid in 0..prev.num_commits {
            let (op0, op1, _) = prev.graph_at(cid);
            let had_unindexed_parent = (op0 & PARENT_UNINDEXED_BIT) != 0
                || ((op1 & PARENT_UNINDEXED_BIT) != 0 && (op1 & !PARENT_UNINDEXED_BIT) == NONE_CID);
            if had_unindexed_parent {
                return false;
            }
        }
        return !prev_has_pruned_commit(prev, odb);
    }
    let mut uncovered = 0usize;
    for cid in 0..prev.num_commits {
        let (op0, op1, ots) = prev.graph_at(cid);
        let had_unindexed_parent = (op0 & PARENT_UNINDEXED_BIT) != 0
            || ((op1 & PARENT_UNINDEXED_BIT) != 0 && (op1 & !PARENT_UNINDEXED_BIT) == NONE_CID);
        if had_unindexed_parent {
            return false;
        }
        let oid = prev.oid_at(cid);
        if !has_cg_now || !odb.is_in_commit_graph(&oid) {
            uncovered += 1;
            if uncovered > 2048 {
                return false;
            }
        }
        let Some(meta) = odb.read_commit_meta_only(&oid) else {
            return false;
        };
        if meta.commit_time.min(super::TS34_MASK) != ots {
            return false;
        }
    }
    true
}

fn stage_cg_fp_refresh_only(
    cache_path: &Path,
    prev: &MappedIndex,
    cg_fp: u32,
    has_commit_graph: bool,
) -> Option<PathBuf> {
    if prev.mmap.len() < HEADER_LEN {
        return None;
    }
    let new_repo_flags = if has_commit_graph {
        prev.repo_flags | REPO_FLAG_HAD_COMMIT_GRAPH
    } else {
        prev.repo_flags & !REPO_FLAG_HAD_COMMIT_GRAPH
    };
    let hdr_tag = keyed_header_tag(
        &prev.secret,
        HeaderTagFields {
            format_version: FORMAT_VERSION,
            nc: prev.num_commits,
            hw: prev.head_walk_len,
            bw: prev.bitset_words_len,
            head: &prev.head_oid,
            core_tag: prev.core_tag,
            words_tag: prev.words_tag,
            cg_fp,
            repo_flags: new_repo_flags,
            shallow_fp: prev.shallow_fp,
        },
    );
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&prev.mmap[..HEADER_LEN]);
    header[44..52].copy_from_slice(&hdr_tag.to_le_bytes());
    header[68..72].copy_from_slice(&cg_fp.to_le_bytes());
    header[72..76].copy_from_slice(&new_repo_flags.to_le_bytes());
    let mut src = open_private_ro(cache_path)?;
    let (mut f, tmp) = open_private_temp(cache_path, "zgidx").ok()?;
    let ok = (|| -> Option<()> {
        let copied = std::io::copy(&mut src, &mut f).ok()?;
        if copied != prev.mmap.len() as u64 {
            return None;
        }
        write_all_at_file(&f, &header, 0).ok()?;
        sync_if_background(&f).ok()
    })();
    drop(src);
    drop(f);
    if ok.is_none() {
        let _ = fs::remove_file(&tmp);
        return None;
    }
    Some(tmp)
}

fn stage_index_with_retry(
    (cache_path, common_git_dir): (&Path, &Path),
    existing: Option<&MappedIndex>,
    missing: &[Oid20],
    main_walk: &[Oid20],
    main_head: &Oid20,
    (cg_fp, shallow_fp): (u32, u32),
    odb: &GitOdb,
) -> Option<PathBuf> {
    let refresh_0 = existing.is_some_and(|p| p.cg_fp != cg_fp);
    match stream_build_and_write_index(
        cache_path,
        existing,
        missing,
        main_walk,
        main_head,
        (cg_fp, shallow_fp),
        (odb, refresh_0, false),
    ) {
        StreamBuildOutcome::Staged(t) => Some(t),
        StreamBuildOutcome::MissingObject => {
            if compute_shallow_fingerprint(common_git_dir) != Some(shallow_fp) {
                return None;
            }
            let fresh_odb = GitOdb::open(common_git_dir)?;
            let fresh_fp = fresh_odb.commit_graph_fingerprint()?;
            let refresh_1 = existing.is_some_and(|p| p.cg_fp != fresh_fp);
            match stream_build_and_write_index(
                cache_path,
                existing,
                missing,
                main_walk,
                main_head,
                (fresh_fp, shallow_fp),
                (&fresh_odb, refresh_1, true),
            ) {
                StreamBuildOutcome::Staged(t) => Some(t),
                _ => None,
            }
        }
        StreamBuildOutcome::Failed => None,
    }
}

struct SavedQueryPolicy {
    rename_warn_mask: u16,
    meta_probe: Option<CompiledProbe>,
    meta_icase: bool,
    exclude_merges: bool,
    only_merges: bool,
    min_commit_ts: Option<u64>,
    max_commit_ts: Option<u64>,
}

impl SavedQueryPolicy {
    fn capture(m: &MappedIndex) -> Self {
        Self {
            rename_warn_mask: m.rename_warn_mask,
            meta_probe: m.meta_probe.clone(),
            meta_icase: m.meta_icase,
            exclude_merges: m.exclude_merges,
            only_merges: m.only_merges,
            min_commit_ts: m.min_commit_ts,
            max_commit_ts: m.max_commit_ts,
        }
    }

    fn restore_onto(&self, m: &mut MappedIndex) {
        m.rename_warn_mask = self.rename_warn_mask;
        m.meta_probe.clone_from(&self.meta_probe);
        m.meta_icase = self.meta_icase;
        m.exclude_merges = self.exclude_merges;
        m.only_merges = self.only_merges;
        m.min_commit_ts = self.min_commit_ts;
        m.max_commit_ts = self.max_commit_ts;
    }
}

pub fn ensure_oids_indexed(
    repo: &RepoContext,
    current: MappedIndex,
    walked: &[Oid20],
) -> Option<MappedIndex> {
    let saved = SavedQueryPolicy::capture(&current);
    let inline_cap = if (current.repo_flags & REPO_FLAG_HAD_COMMIT_GRAPH) != 0 {
        256
    } else {
        64
    };
    if unique_walk_ordered(walked, |o| current.lookup_oid(o).is_none()).len() <= inline_cap {
        return Some(current);
    }
    let Some(cache_path) = repo.cache_path() else {
        return Some(current);
    };
    let Ok(lock_file) = open_private_rw(&cache_path.with_extension("zgidx.lock"), false) else {
        return Some(current);
    };
    if lock_file.try_lock().is_err() {
        return Some(current);
    }
    let odb = GitOdb::open_with_verified_fp(&repo.common_git_dir, Some(current.cg_fp))?;
    let cg_fp = odb.commit_graph_fingerprint()?;
    let shallow_fp = compute_shallow_fingerprint(&repo.common_git_dir)?;
    let mut latest = match MappedIndex::open(&cache_path)
        .filter(|m| m.cg_fp == cg_fp && m.shallow_fp == shallow_fp && m.verify_words())
    {
        Some(m) => {
            drop(current);
            m
        }
        None if current.cg_fp == cg_fp
            && current.shallow_fp == shallow_fp
            && current.verify_words() =>
        {
            current
        }
        None => return None,
    };
    saved.restore_onto(&mut latest);
    let missing = unique_walk_ordered(walked, |o| latest.lookup_oid(o).is_none());
    if missing.is_empty() {
        return Some(latest);
    }
    let main_walk = latest.main_walk_oids();
    let head_oid = latest.head_oid;
    let staged_tmp = stage_index_with_retry(
        (&cache_path, &repo.common_git_dir),
        Some(&latest),
        &missing,
        &main_walk,
        &head_oid,
        (cg_fp, shallow_fp),
        &odb,
    )?;
    drop(latest);
    if atomic_replace_file(&staged_tmp, &cache_path).is_err() {
        let _ = fs::remove_file(&staged_tmp);
        return None;
    }
    write_repo_meta_sidecar(&cache_path, &repo.common_git_dir);
    drop(lock_file);
    MappedIndex::open(&cache_path).map(|mut m| {
        saved.restore_onto(&mut m);
        m
    })
}

pub(super) fn pending_head_tips_for_index(
    repo: &RepoContext,
    m: &MappedIndex,
    head: &Oid20,
) -> Option<(Vec<Oid20>, Oid20)> {
    if m.cg_fp != repo.cached_odb_meta_fp()? || m.shallow_fp != repo.cached_shallow_fp()? {
        return None;
    }
    if m.lookup_oid(head).is_some() {
        return None;
    }
    let odb = GitOdb::open_fast(&repo.common_git_dir)?;
    let max_pending = if odb.has_commit_graph() { 256 } else { 64 };
    let mut cur = *head;
    let mut chain = Vec::new();
    let mut prev_child_ts = u64::MAX;
    for _ in 0..max_pending {
        if let Some(base_cid) = m.lookup_oid(&cur) {
            let (_, _, base_ts) = m.graph_at(base_cid);
            return (!chain.is_empty() && prev_child_ts >= base_ts).then_some((chain, cur));
        }
        let meta = odb.read_commit_meta_only(&cur)?;
        if meta.p1.is_some()
            || meta.extra_parents
            || meta.commit_time > super::TS34_MASK
            || meta.commit_time > prev_child_ts
        {
            return None;
        }
        prev_child_ts = meta.commit_time;
        chain.push(cur);
        cur = meta.p0?;
    }
    let base_cid = m.lookup_oid(&cur)?;
    let (_, _, base_ts) = m.graph_at(base_cid);
    (!chain.is_empty() && prev_child_ts >= base_ts).then_some((chain, cur))
}

pub fn open_pending_head_window(
    repo: &RepoContext,
    head: &Oid20,
) -> Option<(Vec<Oid20>, Oid20, MappedIndex)> {
    if repo.cfg.index_off || repo.cfg.passthrough_only {
        return None;
    }
    let cp = repo.cache_path()?;
    let m = MappedIndex::open(&cp)?;
    let (chain, base_oid) = pending_head_tips_for_index(repo, &m, head)?;
    Some((chain, base_oid, m))
}

fn try_linear_fast_forward(
    odb: &GitOdb,
    mut cur: Oid20,
    target: Oid20,
    min_target_ts: Option<u64>,
    max_steps: usize,
) -> Option<Vec<Oid20>> {
    if target == ZERO_OID {
        return None;
    }
    let mut chain = Vec::new();
    for _ in 0..max_steps {
        if cur == target {
            return Some(chain);
        }
        let meta = odb.read_commit_meta_only(&cur)?;
        if meta.p1.is_some() || meta.extra_parents {
            return None;
        }
        if let Some(min_ts) = min_target_ts
            && meta.commit_time < min_ts
        {
            return None;
        }
        chain.push(cur);
        cur = meta.p0?;
    }
    (cur == target).then_some(chain)
}

fn unindexed_commit_ref_tips(
    repo: &RepoContext,
    odb: &GitOdb,
    prev: Option<&MappedIndex>,
    skip_head: Option<&Oid20>,
) -> Vec<Oid20> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_tip = |raw_oid: Oid20| {
        if raw_oid == ZERO_OID
            || skip_head == Some(&raw_oid)
            || prev.is_some_and(|p| p.lookup_oid(&raw_oid).is_some())
        {
            return;
        }
        let Some(peeled) = odb.peel_any_tag(&raw_oid) else {
            return;
        };
        if skip_head == Some(&peeled)
            || prev.is_some_and(|p| p.lookup_oid(&peeled).is_some())
            || !seen.insert(peeled)
        {
            return;
        }
        if odb.read_commit(&peeled).is_some() {
            out.push(peeled);
        }
    };

    // Always index priority trunk refs (`main`, `master`, `origin/main`, primary `HEAD`) even when
    // a high-velocity repo has thousands of agent/PR refs (`refs.len() > 512`).
    if let Some(ch) = resolve_worktree_head_raw(
        &repo.common_git_dir,
        &repo.common_git_dir,
        &repo.packed_refs,
    ) {
        push_tip(ch);
    }
    for prio_ref in [
        "refs/heads/main",
        "refs/heads/master",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
    ] {
        if let Ok(Some(oid)) = repo.resolve_exact_ref_unpeeled(prio_ref) {
            push_tip(oid);
        }
    }

    if let Some(refs) = repo.list_refs_under_prefix("refs/")
        && refs.len() <= 512
    {
        for (name, raw_oid) in refs {
            if name.starts_with("refs/bisect/")
                || name.starts_with("refs/rewritten/")
                || name.starts_with("refs/worktree/")
            {
                continue;
            }
            push_tip(raw_oid);
        }
    }
    let mut wt_checked = 0usize;
    let _ = for_each_other_worktree_head(repo, false, |hd| {
        if wt_checked >= 64 {
            return Some(());
        }
        wt_checked += 1;
        push_tip(hd);
        Some(())
    });
    out
}

fn walk_unindexed_ref_tips(
    git_bin: &Path,
    global_args: &[OsString],
    work_base: &Path,
    tips: &[Oid20],
    head_oid: &Oid20,
    prev_head_oid: Option<&Oid20>,
) -> Option<Vec<Oid20>> {
    if tips.is_empty() {
        return Some(Vec::new());
    }
    let mut cmd = Command::new(git_bin);
    apply_git_context(&mut cmd, global_args, work_base);
    cmd.args(["--no-pager", "rev-list", "--max-count=65536"]);
    for tip in tips {
        cmd.arg(hex_oid(tip));
    }
    cmd.arg("--not");
    cmd.arg(hex_oid(head_oid));
    if let Some(ph) = prev_head_oid.filter(|&&o| o != ZERO_OID && o != *head_oid) {
        cmd.arg(hex_oid(ph));
    }
    cmd.arg("--");
    spawn_and_read_child_oids(&mut cmd)
}

fn spawn_and_read_child_oids(cmd: &mut Command) -> Option<Vec<Oid20>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let mut reader = BufReader::with_capacity(65_536, stdout);
    let mut line = Vec::with_capacity(64);
    let mut out = Vec::new();
    while reader.read_until(b'\n', &mut line).ok()? > 0 {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if let Some(oid) = parse_hex_oid(trimmed) {
            out.push(oid);
        }
        line.clear();
    }
    child.wait().ok()?.success().then_some(out)
}

fn walk_exact_oid(
    git_bin: &Path,
    global_args: &[OsString],
    work_base: &Path,
    head_oid: &Oid20,
) -> Option<Vec<Oid20>> {
    let hex = hex_oid(head_oid);
    let mut cmd = Command::new(git_bin);
    apply_git_context(&mut cmd, global_args, work_base);
    cmd.args([
        "--no-pager",
        "log",
        "--no-show-signature",
        "--no-notes",
        "--no-color",
        "--no-decorate",
        "--format=%H",
        &*hex,
        "--",
    ]);
    spawn_and_read_child_oids(&mut cmd)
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

fn remap_parent_cid(raw: u32, prev_to_new: &[u32]) -> Option<u32> {
    let unidx = raw & PARENT_UNINDEXED_BIT;
    let cid = raw & !PARENT_UNINDEXED_BIT;
    let mapped = if cid == NONE_CID {
        NONE_CID
    } else {
        *prev_to_new.get(cid as usize)?
    };
    Some(mapped | unidx)
}

struct BlockWordsWriter<W: Write> {
    bw: BufWriter<W>,
    secret: [u8; 32],
    buf: Vec<u64>,
    block_tags: Vec<u64>,
    total_words: usize,
}

impl<W: Write> BlockWordsWriter<W> {
    fn new(inner: W, secret: [u8; 32]) -> Self {
        Self {
            bw: BufWriter::with_capacity(262_144, inner),
            secret,
            buf: Vec::with_capacity(WORDS_BLOCK_U64),
            block_tags: Vec::new(),
            total_words: 0,
        }
    }

    fn flush_block_slice(&mut self, le_words: &[u64]) -> Option<()> {
        let bytes = unsafe {
            std::slice::from_raw_parts(le_words.as_ptr() as *const u8, le_words.len() * 8)
        };
        self.block_tags.push(keyed_fast_hash64(&self.secret, bytes));
        self.bw.write_all(bytes).ok()
    }

    fn push_words(&mut self, slice: &[u64], raw_is_le: bool) -> Option<()> {
        self.total_words = self.total_words.checked_add(slice.len())?;
        let mut idx = 0usize;
        while idx < slice.len() {
            if self.buf.is_empty()
                && (cfg!(target_endian = "little") || raw_is_le)
                && slice.len() - idx >= WORDS_BLOCK_U64
            {
                self.flush_block_slice(&slice[idx..idx + WORDS_BLOCK_U64])?;
                idx += WORDS_BLOCK_U64;
                continue;
            }
            let space = WORDS_BLOCK_U64 - self.buf.len();
            let take = space.min(slice.len() - idx);
            #[cfg(target_endian = "little")]
            {
                let _ = raw_is_le;
                self.buf.extend_from_slice(&slice[idx..idx + take]);
            }
            #[cfg(not(target_endian = "little"))]
            {
                for &w in &slice[idx..idx + take] {
                    self.buf.push(if raw_is_le { w } else { w.to_le() });
                }
            }
            idx += take;
            if self.buf.len() == WORDS_BLOCK_U64 {
                let bytes = unsafe {
                    std::slice::from_raw_parts(self.buf.as_ptr() as *const u8, WORDS_BLOCK_U64 * 8)
                };
                self.block_tags.push(keyed_fast_hash64(&self.secret, bytes));
                self.bw.write_all(bytes).ok()?;
                self.buf.clear();
            }
        }
        Some(())
    }

    fn finish(mut self) -> Option<(W, u64, usize)> {
        if !self.buf.is_empty() {
            let bytes = unsafe {
                std::slice::from_raw_parts(self.buf.as_ptr() as *const u8, self.buf.len() * 8)
            };
            self.block_tags.push(keyed_fast_hash64(&self.secret, bytes));
            self.bw.write_all(bytes).ok()?;
            self.buf.clear();
        }
        let mut btags_bytes = Vec::with_capacity(self.block_tags.len() * 8);
        for &t in &self.block_tags {
            btags_bytes.extend_from_slice(&t.to_le_bytes());
        }
        self.bw.write_all(&btags_bytes).ok()?;
        self.bw.flush().ok()?;
        let words_tag = keyed_fast_hash64(&self.secret, &btags_bytes);
        let inner = self.bw.into_inner().ok()?;
        Some((inner, words_tag, self.total_words))
    }
}

fn stream_build_and_write_index(
    cache_path: &Path,
    prev: Option<&MappedIndex>,
    missing_walk_ordered: &[Oid20],
    head_walk_oids: &[Oid20],
    head_oid: &Oid20,
    (cg_fp, shallow_fp): (u32, u32),
    (odb, refresh_ts, allow_missing_objects): (&GitOdb, bool, bool),
) -> StreamBuildOutcome {
    if *head_oid == ZERO_OID || head_walk_oids.is_empty() {
        return StreamBuildOutcome::Failed;
    }
    let Some(secret) = cache_secret_for_file(cache_path) else {
        return StreamBuildOutcome::Failed;
    };
    let prev_len = prev.map_or(0, |p| p.num_commits);
    let Some(num_commits) = prev_len.checked_add(missing_walk_ordered.len()) else {
        return StreamBuildOutcome::Failed;
    };
    if num_commits == 0 || num_commits >= NONE_CID as usize {
        return StreamBuildOutcome::Failed;
    }

    let oids_off = HEADER_LEN;
    let Some((meta_off, graph_off, walk_off, words_off, table_len)) = (|| {
        let mo = super::checked_align8(oids_off.checked_add(num_commits.checked_mul(20)?)?)?;
        let go = super::checked_align8(mo.checked_add(num_commits.checked_mul(8)?)?)?;
        let wo = super::checked_align8(go.checked_add(num_commits.checked_mul(16)?)?)?;
        let wdo = super::checked_align8(wo.checked_add(head_walk_oids.len().checked_mul(4)?)?)?;
        let tlen = wdo.checked_sub(oids_off)?;
        Some((mo, go, wo, wdo, tlen))
    })() else {
        return StreamBuildOutcome::Failed;
    };

    let Ok((mut raw_f, tmp)) = open_private_temp(cache_path, "zgidx") else {
        return StreamBuildOutcome::Failed;
    };
    if raw_f.seek(SeekFrom::Start(words_off as u64)).is_err() {
        drop(raw_f);
        let _ = fs::remove_file(&tmp);
        return StreamBuildOutcome::Failed;
    }

    let mut writer = BlockWordsWriter::new(raw_f, secret);
    let mut built_metas: Vec<BuiltCommitMeta> = Vec::with_capacity(missing_walk_ordered.len());
    let mut repo_flags: u32 = prev.map_or(0, |p| {
        p.repo_flags
            & !(REPO_FLAG_CLOCK_SKEW
                | REPO_FLAG_HAD_COMMIT_GRAPH
                | REPO_FLAG_MAIN_WALK_LINEAR
                | REPO_FLAG_COMPLETE_DAG)
    });
    if odb.has_commit_graph() {
        repo_flags |= REPO_FLAG_HAD_COMMIT_GRAPH;
    }

    let mut consume_one = |bc: BuiltCommit| -> bool {
        let w_off = writer.total_words;
        let nw = bc.words.len();
        if (w_off as u64) >= (1u64 << 34)
            || (nw as u64) >= (1u64 << 19)
            || writer.push_words(&bc.words, false).is_none()
        {
            return false;
        }
        repo_flags |= bc.repo_flag_bits;
        built_metas.push(BuiltCommitMeta {
            oid: bc.oid,
            flags: bc.flags,
            p0: bc.p0,
            p1: bc.p1,
            extra_parents: bc.extra_parents,
            commit_time: bc.commit_time,
            w_off,
            nw,
        });
        true
    };

    let want_workers = scoped_worker_count(missing_walk_ordered.len());
    if want_workers <= 1 {
        let mut missing_obj = false;
        let mut write_failed = false;
        for &oid in missing_walk_ordered {
            let Some(bc) = build_single_commit_resilient(odb, oid, allow_missing_objects) else {
                missing_obj = true;
                break;
            };
            if !consume_one(bc) {
                write_failed = true;
                break;
            }
        }
        shrink_builder_tls();
        if missing_obj {
            drop(writer);
            let _ = fs::remove_file(&tmp);
            return StreamBuildOutcome::MissingObject;
        }
        if write_failed {
            drop(writer);
            let _ = fs::remove_file(&tmp);
            return StreamBuildOutcome::Failed;
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let missing_obj = AtomicBool::new(false);
        let mut write_failed = false;
        let chunk_sz =
            (missing_walk_ordered.len() / (want_workers * 4)).clamp(BUILD_BATCH_SIZE, 128);

        std::thread::scope(|s| {
            let (tx, rx) = sync_channel::<Vec<BuiltCommit>>(BUILD_CHANNEL_BATCHES);
            let mut spawned = 0usize;
            for _ in 0..want_workers {
                let tx_w = tx.clone();
                let next_ref = &next_idx;
                let abort_ref = &abort;
                let missing_ref = &missing_obj;
                let res = std::thread::Builder::new()
                    .stack_size(2 * 1024 * 1024)
                    .spawn_scoped(s, move || {
                        while !abort_ref.load(AtomicOrdering::Relaxed) {
                            let base = next_ref.fetch_add(chunk_sz, AtomicOrdering::Relaxed);
                            if base >= missing_walk_ordered.len() {
                                break;
                            }
                            let end = (base + chunk_sz).min(missing_walk_ordered.len());
                            let mut batch = Vec::with_capacity(end - base);
                            let mut batch_words = 0usize;
                            let mut send_failed = false;
                            for &oid in &missing_walk_ordered[base..end] {
                                if abort_ref.load(AtomicOrdering::Relaxed) {
                                    break;
                                }
                                match build_single_commit_resilient(odb, oid, allow_missing_objects)
                                {
                                    Some(bc) => {
                                        batch_words = batch_words.saturating_add(bc.words.len());
                                        batch.push(bc);
                                        if batch_words >= 32_768 {
                                            if tx_w.send(std::mem::take(&mut batch)).is_err() {
                                                send_failed = true;
                                                break;
                                            }
                                            batch_words = 0;
                                        }
                                    }
                                    None => {
                                        missing_ref.store(true, AtomicOrdering::Relaxed);
                                        abort_ref.store(true, AtomicOrdering::Relaxed);
                                        break;
                                    }
                                }
                            }
                            if send_failed || (!batch.is_empty() && tx_w.send(batch).is_err()) {
                                break;
                            }
                        }
                        shrink_builder_tls();
                    });
                if res.is_ok() {
                    spawned += 1;
                }
            }
            drop(tx);

            if spawned == 0 {
                for &oid in missing_walk_ordered {
                    let Some(bc) = build_single_commit_resilient(odb, oid, allow_missing_objects)
                    else {
                        missing_obj.store(true, AtomicOrdering::Relaxed);
                        break;
                    };
                    if !consume_one(bc) {
                        write_failed = true;
                        break;
                    }
                }
                shrink_builder_tls();
            } else {
                while let Ok(batch) = rx.recv() {
                    for bc in batch {
                        if !consume_one(bc) {
                            write_failed = true;
                            abort.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                    if write_failed {
                        break;
                    }
                }
                drop(rx);
            }
        });

        if missing_obj.load(AtomicOrdering::Relaxed) {
            drop(writer);
            let _ = fs::remove_file(&tmp);
            return StreamBuildOutcome::MissingObject;
        }
        if write_failed || built_metas.len() != missing_walk_ordered.len() {
            drop(writer);
            let _ = fs::remove_file(&tmp);
            return StreamBuildOutcome::Failed;
        }
    }

    let prev_word_base = writer.total_words;
    if let Some(p) = prev
        && writer.push_words(p.words_slice(), true).is_none()
    {
        drop(writer);
        let _ = fs::remove_file(&tmp);
        return StreamBuildOutcome::Failed;
    }

    let Some((mut file, words_tag, total_words)) = writer.finish() else {
        let _ = fs::remove_file(&tmp);
        return StreamBuildOutcome::Failed;
    };
    if u32::try_from(total_words).is_err() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return StreamBuildOutcome::Failed;
    }

    built_metas.sort_unstable_by_key(|c| c.oid);

    let stage_tables_ok = (|| -> Option<()> {
        let mut oids_bytes = Vec::with_capacity(num_commits * 20);
        let mut meta_words = Vec::with_capacity(num_commits);
        let mut prev_to_new = vec![NONE_CID; prev_len];

        enum GraphSrc {
            Prev(usize),
            New(usize),
        }
        let mut sources = Vec::with_capacity(num_commits);

        let (mut i, mut j) = (0usize, 0usize);
        while i < prev_len || j < built_metas.len() {
            let take_prev = match (i < prev_len, j < built_metas.len()) {
                (true, true) => prev.unwrap().oid_at(i) < built_metas[j].oid,
                (true, false) => true,
                _ => false,
            };
            let new_cid = meta_words.len() as u32;
            if take_prev {
                let p = prev.unwrap();
                let (old_off, nw, fl) = p.meta_at(i);
                let new_off = prev_word_base.checked_add(old_off)?;
                if (new_off as u64) >= (1u64 << 34)
                    || (nw as u64) >= (1u64 << 19)
                    || old_off
                        .checked_add(nw)
                        .is_none_or(|e| e > p.bitset_words_len)
                {
                    return None;
                }
                prev_to_new[i] = new_cid;
                oids_bytes.extend_from_slice(&p.oid_at(i));
                meta_words.push((new_off as u64) | ((nw as u64) << 34) | ((fl as u64) << 53));
                sources.push(GraphSrc::Prev(i));
                i += 1;
            } else {
                let c = &built_metas[j];
                if i < prev_len && prev.unwrap().oid_at(i) == c.oid {
                    return None;
                }
                oids_bytes.extend_from_slice(&c.oid);
                meta_words
                    .push((c.w_off as u64) | ((c.nw as u64) << 34) | ((c.flags as u64) << 53));
                sources.push(GraphSrc::New(j));
                j += 1;
            }
        }
        if meta_words.len() != num_commits {
            return None;
        }

        let mut head_walk_indices = Vec::with_capacity(head_walk_oids.len());
        for target in head_walk_oids {
            head_walk_indices.push(bsearch_oid_table(&oids_bytes, num_commits, target)?);
        }

        let mut tables = vec![0u8; table_len];
        tables[..oids_bytes.len()].copy_from_slice(&oids_bytes);
        for (k, &m) in meta_words.iter().enumerate() {
            let s = (meta_off - oids_off) + k * 8;
            tables[s..s + 8].copy_from_slice(&m.to_le_bytes());
        }
        for (k, src) in sources.iter().enumerate() {
            let (p0_raw, p1_raw, ts) = match *src {
                GraphSrc::Prev(old_cid) => {
                    let p = prev.unwrap();
                    let (op0, op1, ots) = p.graph_at(old_cid);
                    let had_unindexed_parent = (op0 & PARENT_UNINDEXED_BIT) != 0
                        || ((op1 & PARENT_UNINDEXED_BIT) != 0
                            && (op1 & !PARENT_UNINDEXED_BIT) == NONE_CID);
                    if (refresh_ts || had_unindexed_parent)
                        && let Some(meta) = odb.read_commit_meta_only(&p.oid_at(old_cid))
                    {
                        let p0_r = match meta.p0 {
                            None => NONE_CID,
                            Some(ref po) => bsearch_oid_table(&oids_bytes, num_commits, po)
                                .unwrap_or(PARENT_UNINDEXED_BIT | NONE_CID),
                        };
                        let mut p1_r = match meta.p1 {
                            None => NONE_CID,
                            Some(ref po) => bsearch_oid_table(&oids_bytes, num_commits, po)
                                .unwrap_or(PARENT_UNINDEXED_BIT | NONE_CID),
                        };
                        if meta.extra_parents {
                            p1_r |= PARENT_UNINDEXED_BIT;
                        }
                        (p0_r, p1_r, meta.commit_time)
                    } else {
                        (
                            remap_parent_cid(op0, &prev_to_new)?,
                            remap_parent_cid(op1, &prev_to_new)?,
                            ots,
                        )
                    }
                }
                GraphSrc::New(idx) => {
                    let c = &built_metas[idx];
                    let p0_r = match c.p0 {
                        None => NONE_CID,
                        Some(ref po) => bsearch_oid_table(&oids_bytes, num_commits, po)
                            .unwrap_or(PARENT_UNINDEXED_BIT | NONE_CID),
                    };
                    let mut p1_r = match c.p1 {
                        None => NONE_CID,
                        Some(ref po) => bsearch_oid_table(&oids_bytes, num_commits, po)
                            .unwrap_or(PARENT_UNINDEXED_BIT | NONE_CID),
                    };
                    if c.extra_parents {
                        p1_r |= PARENT_UNINDEXED_BIT;
                    }
                    (p0_r, p1_r, c.commit_time)
                }
            };
            let gs = (graph_off - oids_off) + k * 16;
            tables[gs..gs + 4].copy_from_slice(&p0_raw.to_le_bytes());
            tables[gs + 4..gs + 8].copy_from_slice(&p1_raw.to_le_bytes());
            tables[gs + 8..gs + 16].copy_from_slice(&ts.to_le_bytes());
        }
        drop(sources);
        drop(meta_words);
        drop(prev_to_new);
        drop(built_metas);

        let g_base = graph_off - oids_off;
        let ts_in_tables = |cid: usize| -> u64 { le_u64(&tables, g_base + cid * 16 + 8) };
        let mut complete_dag = true;
        let mut clock_skew = false;
        for k in 0..num_commits {
            let s = g_base + k * 16;
            let p0_r = le_u32(&tables, s);
            let p1_r = le_u32(&tables, s + 4);
            let cts = le_u64(&tables, s + 8);
            if (p0_r & PARENT_UNINDEXED_BIT) != 0 || (p1_r & PARENT_UNINDEXED_BIT) != 0 {
                complete_dag = false;
            }
            if cts > super::TS34_MASK {
                clock_skew = true;
            }
            if !clock_skew {
                let p0_skew = (p0_r & PARENT_UNINDEXED_BIT) != 0
                    || (p0_r != NONE_CID && ts_in_tables(p0_r as usize) > cts);
                let p1_cid = p1_r & !PARENT_UNINDEXED_BIT;
                let p1_skew = if (p1_r & PARENT_UNINDEXED_BIT) == 0 {
                    p1_cid != NONE_CID && ts_in_tables(p1_cid as usize) > cts
                } else if p1_cid == NONE_CID {
                    true
                } else {
                    let commit_oid: Oid20 = oids_bytes[k * 20..k * 20 + 20].try_into().unwrap();
                    match odb.read_all_parents_and_tree(&commit_oid) {
                        Some((_, parents)) => parents.iter().any(|po| {
                            bsearch_oid_table(&oids_bytes, num_commits, po)
                                .is_none_or(|pc| ts_in_tables(pc as usize) > cts)
                        }),
                        None => true,
                    }
                };
                if p0_skew || p1_skew {
                    clock_skew = true;
                }
            }
        }
        if clock_skew {
            repo_flags |= REPO_FLAG_CLOCK_SKEW;
        }
        if complete_dag {
            repo_flags |= REPO_FLAG_COMPLETE_DAG;
        }
        drop(oids_bytes);

        // Compute strict 30-bit topological generation numbers (`1..=GEN_MAX`; `0` if any
        // ancestor has `PARENT_UNINDEXED_BIT`, cycle, or exceeds `GEN_MAX`) and pack into
        // `((gen as u64) << 34) | (cts & TS34_MASK)` with zero extra disk bytes!
        let mut gens = vec![0u32; num_commits];
        let mut dfs_st = vec![0u8; num_commits];
        let mut dfs_stack: Vec<(usize, bool)> = Vec::with_capacity(1024);
        for root in 0..num_commits {
            if dfs_st[root] != 0 {
                continue;
            }
            dfs_stack.push((root, false));
            while let Some((u, post)) = dfs_stack.pop() {
                if !post {
                    if dfs_st[u] != 0 {
                        continue;
                    }
                    dfs_st[u] = 1;
                    let s = g_base + u * 16;
                    let p0_r = le_u32(&tables, s);
                    let p1_r = le_u32(&tables, s + 4);
                    if (p0_r & PARENT_UNINDEXED_BIT) != 0 || (p1_r & PARENT_UNINDEXED_BIT) != 0 {
                        gens[u] = 0;
                        dfs_st[u] = 2;
                        continue;
                    }
                    dfs_stack.push((u, true));
                    for p in [p1_r, p0_r] {
                        if p != NONE_CID {
                            let pc = p as usize;
                            if pc < num_commits && dfs_st[pc] == 0 {
                                dfs_stack.push((pc, false));
                            }
                        }
                    }
                } else {
                    let s = g_base + u * 16;
                    let p0_r = le_u32(&tables, s);
                    let p1_r = le_u32(&tables, s + 4);
                    let mut max_pg = 0u32;
                    let mut ok = true;
                    for p in [p0_r, p1_r] {
                        if p != NONE_CID {
                            let pc = p as usize;
                            if pc >= num_commits || dfs_st[pc] != 2 || gens[pc] == 0 {
                                ok = false;
                                break;
                            }
                            max_pg = max_pg.max(gens[pc]);
                        }
                    }
                    gens[u] = if ok && max_pg < super::GEN_MAX {
                        max_pg + 1
                    } else {
                        0
                    };
                    dfs_st[u] = 2;
                }
            }
        }
        drop(dfs_st);
        drop(dfs_stack);
        for (k, &g) in gens.iter().enumerate() {
            let s = g_base + k * 16 + 8;
            let cts = le_u64(&tables, s).min(super::TS34_MASK);
            let packed = ((g as u64) << 34) | cts;
            tables[s..s + 8].copy_from_slice(&packed.to_le_bytes());
        }
        drop(gens);
        let head_walk_len = head_walk_indices.len();
        let mut main_linear = head_walk_len > 0;
        for (k, &cid) in head_walk_indices.iter().enumerate() {
            let s = (walk_off - oids_off) + k * 4;
            tables[s..s + 4].copy_from_slice(&cid.to_le_bytes());
            if main_linear {
                let gs = g_base + (cid as usize) * 16;
                let p0_r = le_u32(&tables, gs);
                let p1_r = le_u32(&tables, gs + 4);
                let expected_p0 = head_walk_indices.get(k + 1).copied().unwrap_or(NONE_CID);
                if p1_r != NONE_CID || p0_r != expected_p0 {
                    main_linear = false;
                }
            }
        }
        if main_linear {
            repo_flags |= REPO_FLAG_MAIN_WALK_LINEAR;
        }
        drop(head_walk_indices);

        let core_tag = keyed_fast_hash64(&secret, &tables);
        let hdr_tag = keyed_header_tag(
            &secret,
            HeaderTagFields {
                format_version: FORMAT_VERSION,
                nc: num_commits,
                hw: head_walk_len,
                bw: total_words,
                head: head_oid,
                core_tag,
                words_tag,
                cg_fp,
                repo_flags,
                shallow_fp,
            },
        );
        let mut header = [0u8; HEADER_LEN];
        header[0..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&(num_commits as u32).to_le_bytes());
        header[16..20].copy_from_slice(&(head_walk_len as u32).to_le_bytes());
        header[20..24].copy_from_slice(&(total_words as u32).to_le_bytes());
        header[24..44].copy_from_slice(head_oid);
        header[44..52].copy_from_slice(&hdr_tag.to_le_bytes());
        header[52..60].copy_from_slice(&core_tag.to_le_bytes());
        header[60..68].copy_from_slice(&words_tag.to_le_bytes());
        header[68..72].copy_from_slice(&cg_fp.to_le_bytes());
        header[72..76].copy_from_slice(&repo_flags.to_le_bytes());
        header[76..80].copy_from_slice(&shallow_fp.to_le_bytes());

        file.seek(SeekFrom::Start(0)).ok()?;
        file.write_all(&header).ok()?;
        file.write_all(&tables).ok()?;
        sync_if_background(&file).ok()
    })();

    drop(file);
    if stage_tables_ok.is_none() {
        let _ = fs::remove_file(&tmp);
        return StreamBuildOutcome::Failed;
    }
    StreamBuildOutcome::Staged(tmp)
}
