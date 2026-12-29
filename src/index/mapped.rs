//! Zero-copy `ZGITIDX1` `mmap` reader, lazy `4 KiB` NH-SipHash block verification, table
//! accessors, and single-commit 7-domain Bloom match predicates.

use std::{
    cmp::Ordering,
    io::Read,
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering as AtomicOrdering},
    },
    time::{Duration, SystemTime},
};

use memmap2::Mmap;

use crate::{
    auth::{
        HeaderTagFields, cache_secret_for_file, keyed_fast_hash64, keyed_header_tag,
        sidecar_body_tag,
    },
    log_engine::FilterSpec,
    needle::NeedlePlan,
    odb::{Oid20, ZERO_OID},
    sys::{
        heal_cache_permissions, le_u32, le_u64, maintain_walk_sidecar, open_private_ro,
        open_private_ro_meta, touch_cache_daily,
    },
};

use super::{
    COMMIT_FLAG_CONTENT_SAT, COMMIT_FLAG_COPY_HEAVY, COMMIT_FLAG_HAS_COPIES,
    COMMIT_FLAG_HAS_RENAMES, COMMIT_FLAG_ICASE_FOLD, COMMIT_FLAG_MERGE, COMMIT_FLAG_RENAME_HEAVY,
    COMMIT_FLAG_SATURATED, COMMIT_FLAG_SHORT_SKIP, FORMAT_VERSION, HEADER_LEN, MAGIC, NONE_CID,
    PARENT_UNINDEXED_BIT, RepoContext, WALK_MAGIC, WORDS_BLOCK_SHIFT, WORDS_BLOCK_U64,
    cache::{check_zgmeta_status, write_repo_meta_sidecar},
    checked_align8,
    probe::{CheapProbeTracker, CompiledProbe, PathSet, QueryGram, compile_probe},
};

const MAINT_NEEDS_PERM_HEAL: u8 = 1 << 0;
const MAINT_NEEDS_DAILY_TOUCH: u8 = 1 << 1;
const MAINT_MISSING_ZGMETA: u8 = 1 << 2;

#[derive(Clone, Copy, Default)]
pub struct QueryPolicy<'a> {
    pub explicit_no_renames: bool,
    pub custom_rename_limit: bool,
    pub copy_detection: bool,
    pub meta_plan: Option<&'a NeedlePlan>,
    pub meta_icase: bool,
    pub exclude_merges: bool,
    pub only_merges: bool,
    pub min_commit_ts: Option<u64>,
    pub max_commit_ts: Option<u64>,
}

pub struct MappedIndex {
    pub(super) mmap: Mmap,
    pub(super) secret: [u8; 32],
    pub(super) num_commits: usize,
    pub(super) head_walk_len: usize,
    pub(super) bitset_words_len: usize,
    pub head_oid: Oid20,
    pub(super) core_tag: u64,
    pub(super) words_tag: u64,
    pub(crate) cg_fp: u32,
    pub(crate) shallow_fp: u32,
    pub repo_flags: u32,
    pub rename_warn_mask: u16,
    maintenance_flags: u8,
    pub(super) meta_probe: Option<CompiledProbe>,
    pub(super) meta_icase: bool,
    pub(super) exclude_merges: bool,
    pub(super) only_merges: bool,
    pub(super) min_commit_ts: Option<u64>,
    pub(super) max_commit_ts: Option<u64>,
    oids_off: usize,
    meta_off: usize,
    graph_off: usize,
    walk_off: usize,
    words_off: usize,
    btags_off: usize,
    num_blocks: usize,
    verified_blocks: Vec<AtomicU64>,
    core_state: AtomicU8,
    btags_state: AtomicU8,
    pub(super) corrupt_block: AtomicBool,
    pub(super) wt_walk_cache: OnceLock<Option<(Oid20, Vec<usize>)>>,
}

#[cfg(unix)]
fn advise_words_region(mmap: &[u8], words_off: usize, btags_off: usize, advice: libc::c_int) {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let pg = if ps > 0 { ps as usize } else { 4096 };
    let start = (words_off + pg - 1) & !(pg - 1);
    if btags_off > start && btags_off <= mmap.len() {
        unsafe {
            let _ = libc::madvise(
                mmap.as_ptr().add(start) as *mut libc::c_void,
                btags_off - start,
                advice,
            );
        }
    }
}

impl MappedIndex {
    pub fn open(path: &Path) -> Option<Self> {
        let (file, file_meta) = open_private_ro_meta(path)?;
        let mmap = unsafe { Mmap::map(&file) }.ok()?;
        if mmap.len() < HEADER_LEN || &mmap[0..8] != MAGIC {
            return None;
        }
        if le_u32(&mmap, 8) != FORMAT_VERSION {
            return None;
        }
        let num_commits = le_u32(&mmap, 12) as usize;
        let head_walk_len = le_u32(&mmap, 16) as usize;
        let bitset_words_len = le_u32(&mmap, 20) as usize;
        let head_oid: Oid20 = mmap[24..44].try_into().ok()?;
        if num_commits == 0 || head_walk_len == 0 || head_oid == ZERO_OID {
            return None;
        }
        let hdr_tag = le_u64(&mmap, 44);
        let core_tag = le_u64(&mmap, 52);
        let words_tag = le_u64(&mmap, 60);
        let cg_fp = le_u32(&mmap, 68);
        let repo_flags = le_u32(&mmap, 72);
        let shallow_fp = le_u32(&mmap, 76);
        let secret = cache_secret_for_file(path)?;
        if hdr_tag
            != keyed_header_tag(
                &secret,
                HeaderTagFields {
                    format_version: FORMAT_VERSION,
                    nc: num_commits,
                    hw: head_walk_len,
                    bw: bitset_words_len,
                    head: &head_oid,
                    core_tag,
                    words_tag,
                    cg_fp,
                    repo_flags,
                    shallow_fp,
                },
            )
        {
            return None;
        }

        let oids_off = HEADER_LEN;
        let meta_off = checked_align8(oids_off.checked_add(num_commits.checked_mul(20)?)?)?;
        let graph_off = checked_align8(meta_off.checked_add(num_commits.checked_mul(8)?)?)?;
        let walk_off = checked_align8(graph_off.checked_add(num_commits.checked_mul(16)?)?)?;
        let words_off = checked_align8(walk_off.checked_add(head_walk_len.checked_mul(4)?)?)?;
        let num_blocks = bitset_words_len.div_ceil(WORDS_BLOCK_U64);
        let btags_off = words_off.checked_add(bitset_words_len.checked_mul(8)?)?;
        if mmap.len() != btags_off.checked_add(num_blocks.checked_mul(8)?)? {
            return None;
        }
        #[cfg(unix)]
        if bitset_words_len >= 131_072 {
            advise_words_region(&mmap, words_off, btags_off, libc::MADV_RANDOM);
        }
        let mut maintenance_flags = 0u8;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let bad_file = (file_meta.permissions().mode() & 0o077) != 0;
            let bad_dir = path.parent().is_some_and(|dir| {
                std::fs::symlink_metadata(dir).is_ok_and(|dm| {
                    dm.file_type().is_dir()
                        && dm.uid() == crate::sys::euid()
                        && (dm.permissions().mode() & 0o077) != 0
                        && crate::sys::is_dedicated_zgit_cache_dir(dir, &dm)
                })
            });
            if bad_file || bad_dir {
                maintenance_flags |= MAINT_NEEDS_PERM_HEAL;
            }
        }
        if let Ok(mtime) = file_meta.modified()
            && SystemTime::now().duration_since(mtime).unwrap_or_default()
                >= Duration::from_secs(24 * 3600)
        {
            maintenance_flags |= MAINT_NEEDS_DAILY_TOUCH;
        }
        let (external_write, has_v2_meta) = check_zgmeta_status(path, &file_meta);
        if !has_v2_meta || external_write {
            maintenance_flags |= MAINT_MISSING_ZGMETA;
        }
        let verified_blocks = (0..num_blocks.div_ceil(64))
            .map(|_| AtomicU64::new(0))
            .collect();
        let out = Self {
            mmap,
            secret,
            num_commits,
            head_walk_len,
            bitset_words_len,
            head_oid,
            core_tag,
            words_tag,
            cg_fp,
            shallow_fp,
            repo_flags,
            rename_warn_mask: COMMIT_FLAG_RENAME_HEAVY,
            maintenance_flags,
            meta_probe: None,
            meta_icase: false,
            exclude_merges: false,
            only_merges: false,
            min_commit_ts: None,
            max_commit_ts: None,
            oids_off,
            meta_off,
            graph_off,
            walk_off,
            words_off,
            btags_off,
            num_blocks,
            verified_blocks,
            core_state: AtomicU8::new(0),
            btags_state: AtomicU8::new(0),
            corrupt_block: AtomicBool::new(false),
            wt_walk_cache: OnceLock::new(),
        };
        if external_write && !out.verify_words() {
            return None;
        }
        Some(out)
    }

    #[inline]
    pub(super) fn run_warm_housekeeping(&self, repo: &RepoContext, cp: &Path) {
        let using_walk_sidecar = repo.head_oid.is_some_and(|h| h != self.head_oid);
        if self.maintenance_flags == 0 && !using_walk_sidecar {
            return;
        }
        if using_walk_sidecar && let Some(wp) = repo.worktree_walk_path() {
            maintain_walk_sidecar(&wp);
        }
        if self.maintenance_flags == 0 {
            return;
        }
        let Ok(lf) = crate::sys::open_private_rw(&cp.with_extension("zgidx.lock"), false) else {
            return;
        };
        if lf.try_lock().is_err() {
            return;
        }
        if (self.maintenance_flags & MAINT_NEEDS_PERM_HEAL) != 0 {
            heal_cache_permissions(cp);
        }
        let touched =
            (self.maintenance_flags & MAINT_NEEDS_DAILY_TOUCH) != 0 && touch_cache_daily(cp);
        if touched || (self.maintenance_flags & MAINT_MISSING_ZGMETA) != 0 {
            write_repo_meta_sidecar(cp, &repo.common_git_dir);
        }
    }

    #[cold]
    #[inline(never)]
    fn verify_core_slow(&self) -> bool {
        #[cfg(unix)]
        if self.words_off >= 8 * 1024 * 1024 {
            unsafe {
                let _ = libc::madvise(
                    self.mmap.as_ptr() as *mut libc::c_void,
                    self.words_off,
                    libc::MADV_WILLNEED,
                );
            }
        }
        if keyed_fast_hash64(&self.secret, &self.mmap[self.oids_off..self.words_off])
            == self.core_tag
        {
            self.core_state.store(1, AtomicOrdering::Release);
            true
        } else {
            self.core_state.store(2, AtomicOrdering::Release);
            self.corrupt_block.store(true, AtomicOrdering::Release);
            false
        }
    }

    #[inline]
    pub fn ensure_core_verified(&self) -> bool {
        match self.core_state.load(AtomicOrdering::Acquire) {
            1 => true,
            2 => false,
            _ => self.verify_core_slow(),
        }
    }

    #[cold]
    #[inline(never)]
    fn verify_btags_slow(&self) -> bool {
        if keyed_fast_hash64(&self.secret, &self.mmap[self.btags_off..]) == self.words_tag {
            self.btags_state.store(1, AtomicOrdering::Release);
            true
        } else {
            self.btags_state.store(2, AtomicOrdering::Release);
            self.corrupt_block.store(true, AtomicOrdering::Release);
            false
        }
    }

    #[inline]
    pub(super) fn ensure_btags_verified(&self) -> bool {
        match self.btags_state.load(AtomicOrdering::Acquire) {
            1 => true,
            2 => false,
            _ => self.verify_btags_slow(),
        }
    }

    #[inline]
    pub fn has_corrupt_block(&self) -> bool {
        self.corrupt_block.load(AtomicOrdering::Acquire)
    }

    #[cold]
    #[inline(never)]
    fn verify_block_slow(&self, blk: usize) -> bool {
        if blk >= self.num_blocks || self.has_corrupt_block() || !self.ensure_btags_verified() {
            return false;
        }
        let word_start = blk * WORDS_BLOCK_U64;
        let word_end = (word_start + WORDS_BLOCK_U64).min(self.bitset_words_len);
        let byte_start = self.words_off + word_start * 8;
        let byte_end = self.words_off + word_end * 8;
        let expected = le_u64(&self.mmap, self.btags_off + blk * 8);
        if keyed_fast_hash64(&self.secret, &self.mmap[byte_start..byte_end]) != expected {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return false;
        }
        self.verified_blocks[blk >> 6].fetch_or(1u64 << (blk & 63), AtomicOrdering::Release);
        true
    }

    #[inline]
    pub(super) fn ensure_word_verified(&self, abs_word_idx: usize) -> bool {
        let blk = abs_word_idx >> WORDS_BLOCK_SHIFT;
        if blk >= self.num_blocks {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return false;
        }
        let mask = 1u64 << (blk & 63);
        (self.verified_blocks[blk >> 6].load(AtomicOrdering::Acquire) & mask) != 0
            || self.verify_block_slow(blk)
    }

    pub fn verify_words(&self) -> bool {
        if self.has_corrupt_block() || !self.ensure_core_verified() || !self.ensure_btags_verified()
        {
            return false;
        }
        #[cfg(unix)]
        if self.bitset_words_len >= 131_072 {
            advise_words_region(
                &self.mmap,
                self.words_off,
                self.btags_off,
                libc::MADV_SEQUENTIAL,
            );
        }
        let mut ok = true;
        for blk in 0..self.num_blocks {
            let mask = 1u64 << (blk & 63);
            if (self.verified_blocks[blk >> 6].load(AtomicOrdering::Acquire) & mask) == 0
                && !self.verify_block_slow(blk)
            {
                ok = false;
                break;
            }
        }
        #[cfg(unix)]
        if ok && self.bitset_words_len >= 131_072 {
            advise_words_region(
                &self.mmap,
                self.words_off,
                self.btags_off,
                libc::MADV_RANDOM,
            );
        }
        ok
    }

    pub fn with_query_policy(mut self, p: QueryPolicy<'_>) -> Self {
        let heavy_bit = if p.copy_detection {
            COMMIT_FLAG_RENAME_HEAVY | COMMIT_FLAG_COPY_HEAVY
        } else {
            COMMIT_FLAG_RENAME_HEAVY
        };
        let any_bit = if p.copy_detection {
            COMMIT_FLAG_HAS_RENAMES | COMMIT_FLAG_HAS_COPIES
        } else {
            COMMIT_FLAG_HAS_RENAMES
        };
        self.rename_warn_mask = if p.explicit_no_renames {
            0
        } else if p.custom_rename_limit {
            heavy_bit | any_bit
        } else {
            heavy_bit
        };
        self.meta_probe = p.meta_plan.and_then(compile_probe);
        self.meta_icase = p.meta_icase;
        self.exclude_merges = p.exclude_merges;
        self.only_merges = p.only_merges;
        self.min_commit_ts = p.min_commit_ts;
        self.max_commit_ts = p.max_commit_ts;
        self
    }

    pub fn num_commits(&self) -> usize {
        self.num_commits
    }

    pub fn file_len(&self) -> usize {
        self.mmap.len()
    }

    pub fn has_current_walk(&self, repo: &RepoContext, head_oid: &Oid20) -> bool {
        if self.head_oid == *head_oid && self.head_walk_len > 0 {
            return true;
        }
        if let Some(hcid) = self.lookup_oid(head_oid)
            && (self.repo_flags & super::REPO_FLAG_CLOCK_SKEW) == 0
            && self.graph_gen_at(hcid).3 > 0
        {
            return true;
        }
        self.read_worktree_walk(repo, head_oid).is_some()
    }

    pub fn total_words(&self) -> usize {
        self.bitset_words_len
    }

    pub fn head_commit_ts(&self, repo: &RepoContext, head_oid: &Oid20) -> Option<u64> {
        let cids = self.cached_walk_prefix(repo, head_oid, 1)?;
        let cid = *cids.first()?;
        Some(self.graph_at(cid).2)
    }

    pub fn has_early_head_hits(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        spec: &FilterSpec<'_>,
        path_set: Option<&PathSet>,
        window: usize,
        need: usize,
    ) -> bool {
        let probe = compile_probe(spec.needle);
        let words = self.words_slice();
        let Some(cids) = self.cached_walk_prefix(repo, head_oid, window) else {
            return false;
        };
        let mut hits = 0usize;
        for cid in cids {
            if path_set.is_some_and(|ps| !self.commit_matches_path_set(cid, words, ps)) {
                continue;
            }
            if self.commit_matches(
                cid,
                words,
                probe.as_ref(),
                spec.include_merges,
                spec.icase_regex,
            ) {
                hits += 1;
                if hits >= need {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn cached_walk_prefix(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        limit: usize,
    ) -> Option<Vec<usize>> {
        if self.head_oid == *head_oid && self.head_walk_len > 0 {
            (0..self.head_walk_len.min(limit))
                .map(|p| self.walk_cid_at(p))
                .collect()
        } else {
            let v = self.read_worktree_walk(repo, head_oid)?;
            Some(v[..v.len().min(limit)].to_vec())
        }
    }

    pub(super) fn cached_walk_cids(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
    ) -> Option<Vec<usize>> {
        if self.head_oid == *head_oid && self.head_walk_len > 0 {
            (0..self.head_walk_len)
                .map(|p| self.walk_cid_at(p))
                .collect()
        } else {
            self.read_worktree_walk(repo, head_oid)
                .map(<[usize]>::to_vec)
        }
    }

    /// Reconstructs the chronological walk for a strictly linear (zero-merge) indexed branch in
    /// memory without spawning `git log --format=%H`.
    pub(super) fn try_in_memory_linear_walk(&self, head_oid: &Oid20) -> Option<Vec<Oid20>> {
        if !self.ensure_core_verified() {
            return None;
        }
        let mut cur_cid = self.lookup_oid(head_oid)?;
        let mut out = Vec::with_capacity(self.head_walk_len.max(16));
        for _ in 0..=self.num_commits {
            out.push(self.oid_at(cur_cid));
            let (p0, p1, _) = self.graph_at(cur_cid);
            if p1 != NONE_CID || (p0 & PARENT_UNINDEXED_BIT) != 0 {
                return None;
            }
            if p0 == NONE_CID {
                return Some(out);
            }
            let next_cid = p0 as usize;
            if next_cid >= self.num_commits {
                return None;
            }
            cur_cid = next_cid;
        }
        None
    }

    fn resolve_in_memory_walk_cids(&self, expected_head: &Oid20) -> Option<Vec<usize>> {
        if !self.ensure_core_verified() {
            return None;
        }
        let head_cid = self.lookup_oid(expected_head)?;
        // Fast Path A: `main_walk` is strictly linear (`REPO_FLAG_MAIN_WALK_LINEAR`), and
        // `expected_head` is an ancestor on `main` (e.g. `git bisect`, detached worktree at `main~k`).
        if (self.repo_flags & super::REPO_FLAG_MAIN_WALK_LINEAR) != 0 && self.head_walk_len > 0 {
            for pos in 0..self.head_walk_len {
                if self.walk_cid_at(pos) == Some(head_cid) {
                    return (pos..self.head_walk_len)
                        .map(|p| self.walk_cid_at(p))
                        .collect();
                }
            }
        }
        // Fast Path B: `expected_head` is a strictly linear feature branch on top of `self.head_oid`
        // (with monotonic timestamps across the branch point when `main` has merges), OR strictly
        // linear all the way to the root commit (`p0 == NONE_CID`). Zero `.zgwalk` files needed!
        let main_head_cid = (self.head_walk_len > 0)
            .then(|| self.walk_cid_at(0))
            .flatten();
        let main_linear = (self.repo_flags & super::REPO_FLAG_MAIN_WALK_LINEAR) != 0;
        let mut cur_cid = head_cid;
        let mut prefix_cids = Vec::with_capacity(64);
        let mut min_prefix_ts = u64::MAX;
        for _ in 0..=self.num_commits {
            if Some(cur_cid) == main_head_cid {
                let (_, _, main_ts) = self.graph_at(cur_cid);
                if main_linear || min_prefix_ts >= main_ts {
                    prefix_cids.reserve(self.head_walk_len);
                    for p in 0..self.head_walk_len {
                        prefix_cids.push(self.walk_cid_at(p)?);
                    }
                    return Some(prefix_cids);
                }
                break;
            }
            let (p0, p1, ts) = self.graph_at(cur_cid);
            if p1 != NONE_CID || (p0 & PARENT_UNINDEXED_BIT) != 0 {
                break;
            }
            prefix_cids.push(cur_cid);
            min_prefix_ts = min_prefix_ts.min(ts);
            if p0 == NONE_CID {
                return Some(prefix_cids);
            }
            let next_cid = p0 as usize;
            if next_cid >= self.num_commits {
                return None;
            }
            cur_cid = next_cid;
        }
        // Fast Path C: Non-linear indexed `HEAD` (e.g. `git bisect` detach or merge tip on a
        // merge-containing `main` without clock skew). `(ts DESC, seq ASC)` matches Git's
        // `commit_list_insert_by_date` with zero `.zgwalk` sidecars or `git log` spawns!
        if (self.repo_flags & super::REPO_FLAG_CLOCK_SKEW) == 0 {
            let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
            let mut pq: std::collections::BinaryHeap<(u64, std::cmp::Reverse<u64>, usize)> =
                std::collections::BinaryHeap::new();
            let mut seq = 0u64;
            seen[head_cid >> 6] |= 1u64 << (head_cid & 63);
            let (_, _, head_ts) = self.graph_at(head_cid);
            pq.push((head_ts, std::cmp::Reverse(seq), head_cid));
            let mut out = Vec::with_capacity(self.head_walk_len.min(self.num_commits));
            while let Some((_, _, cid)) = pq.pop() {
                out.push(cid);
                let (p0, p1, _) = self.graph_at(cid);
                if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                    return None;
                }
                for p in [p0, p1] {
                    if p != NONE_CID {
                        let pc = p as usize;
                        if pc >= self.num_commits {
                            return None;
                        }
                        let w = pc >> 6;
                        let m = 1u64 << (pc & 63);
                        if (seen[w] & m) == 0 {
                            seen[w] |= m;
                            seq += 1;
                            let (_, _, pts) = self.graph_at(pc);
                            pq.push((pts, std::cmp::Reverse(seq), pc));
                        }
                    }
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
        None
    }

    fn read_worktree_walk(&self, repo: &RepoContext, expected_head: &Oid20) -> Option<&[usize]> {
        let cached = self.wt_walk_cache.get_or_init(|| {
            if let Some(in_mem) = self.resolve_in_memory_walk_cids(expected_head) {
                return Some((*expected_head, in_mem));
            }
            let path = repo.walk_sidecar_path(expected_head)?;
            let file = open_private_ro(&path)?;
            let mut bytes = Vec::new();
            file.take(64 * 1024 * 1024).read_to_end(&mut bytes).ok()?;
            if bytes.len() < 40 || &bytes[0..8] != WALK_MAGIC {
                return None;
            }
            let file_head: Oid20 = bytes[8..28].try_into().ok()?;
            if file_head != *expected_head {
                return None;
            }
            let payload_end = bytes.len() - 8;
            let stored_tag = le_u64(&bytes, payload_end);
            let secret = cache_secret_for_file(&path)?;
            if sidecar_body_tag(&secret, &bytes[8..payload_end]) != stored_tag {
                return None;
            }
            let len = le_u32(&bytes, 28) as usize;
            if len == 0 || payload_end != 32usize.checked_add(len.checked_mul(20)?)? {
                return None;
            }
            if !self.ensure_core_verified() {
                return None;
            }
            let mut cids = Vec::with_capacity(len);
            for k in 0..len {
                let s = 32 + k * 20;
                let oid: Oid20 = bytes[s..s + 20].try_into().ok()?;
                cids.push(self.lookup_oid(&oid)?);
            }
            Some((file_head, cids))
        });
        cached
            .as_ref()
            .filter(|(h, _)| h == expected_head)
            .map(|(_, cids)| cids.as_slice())
    }

    pub fn main_walk_oids(&self) -> Vec<Oid20> {
        (0..self.head_walk_len)
            .filter_map(|p| self.walk_cid_at(p).map(|c| self.oid_at(c)))
            .collect()
    }

    pub fn saturated_and_merge_counts(&self) -> (usize, usize) {
        let (mut sat, mut mrg) = (0usize, 0usize);
        for i in 0..self.num_commits {
            let (_, _, fl) = self.meta_at(i);
            sat += usize::from((fl & (COMMIT_FLAG_SATURATED | COMMIT_FLAG_CONTENT_SAT)) != 0);
            mrg += usize::from((fl & COMMIT_FLAG_MERGE) != 0);
        }
        (sat, mrg)
    }

    pub(super) fn cheapest_non_matching_from_cids(
        &self,
        cids: impl Iterator<Item = usize>,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<Oid20> {
        let probe = compile_probe(plan);
        let words = self.words_slice();
        let mut tracker = CheapProbeTracker::default();
        for cid in cids {
            if self.commit_matches(cid, words, probe.as_ref(), include_merges, icase_regex) {
                continue;
            }
            tracker.observe_cid(self, cid);
            if tracker.done() {
                break;
            }
        }
        tracker.finish()
    }

    pub fn cheapest_non_matching_oid_in_slice(
        &self,
        walked: &[Oid20],
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<Oid20> {
        self.cheapest_non_matching_from_cids(
            walked
                .iter()
                .rev()
                .take(256)
                .filter_map(|o| self.lookup_oid(o)),
            plan,
            include_merges,
            icase_regex,
        )
    }

    #[inline]
    pub fn oid_at(&self, idx: usize) -> Oid20 {
        if idx >= self.num_commits || !self.ensure_core_verified() {
            return ZERO_OID;
        }
        self.mmap[self.oids_off + idx * 20..self.oids_off + idx * 20 + 20]
            .try_into()
            .unwrap_or(ZERO_OID)
    }

    #[inline]
    pub(super) fn walk_cid_at(&self, pos: usize) -> Option<usize> {
        if !self.ensure_core_verified() {
            return None;
        }
        let s = self.walk_off.checked_add(pos.checked_mul(4)?)?;
        let cid = le_u32(self.mmap.get(s..s + 4)?, 0) as usize;
        (cid < self.num_commits).then_some(cid)
    }

    #[inline]
    pub(super) fn meta_at(&self, idx: usize) -> (usize, usize, u16) {
        if idx >= self.num_commits || !self.ensure_core_verified() {
            return (0, 0, COMMIT_FLAG_SATURATED);
        }
        let s = self.meta_off + idx * 8;
        let Some(bytes) = self.mmap.get(s..s + 8) else {
            return (0, 0, COMMIT_FLAG_SATURATED);
        };
        let raw = le_u64(bytes, 0);
        let w_off = usize::try_from(raw & ((1u64 << 34) - 1)).unwrap_or(usize::MAX);
        let nw = usize::try_from((raw >> 34) & ((1u64 << 19) - 1)).unwrap_or(usize::MAX);
        (w_off, nw, (raw >> 53) as u16)
    }

    #[inline]
    pub(super) fn graph_gen_at(&self, idx: usize) -> (u32, u32, u64, u32) {
        if idx >= self.num_commits || !self.ensure_core_verified() {
            return (
                PARENT_UNINDEXED_BIT | NONE_CID,
                PARENT_UNINDEXED_BIT | NONE_CID,
                0,
                0,
            );
        }
        let s = self.graph_off + idx * 16;
        let Some(bytes) = self.mmap.get(s..s + 16) else {
            return (
                PARENT_UNINDEXED_BIT | NONE_CID,
                PARENT_UNINDEXED_BIT | NONE_CID,
                0,
                0,
            );
        };
        let raw_ts_gen = le_u64(bytes, 8);
        (
            le_u32(bytes, 0),
            le_u32(bytes, 4),
            raw_ts_gen & super::TS34_MASK,
            (raw_ts_gen >> 34) as u32,
        )
    }

    #[inline]
    pub(super) fn graph_at(&self, idx: usize) -> (u32, u32, u64) {
        let (p0, p1, ts, _) = self.graph_gen_at(idx);
        (p0, p1, ts)
    }

    #[inline]
    pub(super) fn words_slice(&self) -> &[u64] {
        unsafe {
            std::slice::from_raw_parts(
                self.mmap.as_ptr().add(self.words_off) as *const u64,
                self.bitset_words_len,
            )
        }
    }

    pub fn lookup_oid(&self, oid: &Oid20) -> Option<usize> {
        if !self.ensure_core_verified() {
            return None;
        }
        let (mut left, mut right) = (0usize, self.num_commits);
        while left < right {
            let mid = left + (right - left) / 2;
            let s = self.oids_off + mid * 20;
            match self.mmap[s..s + 20].cmp(oid) {
                Ordering::Less => left = mid + 1,
                Ordering::Greater => right = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    #[inline]
    pub(super) fn commit_matches_path_set(
        &self,
        cid: usize,
        arena: &[u64],
        path_set: &PathSet,
    ) -> bool {
        let (w_off, n_words, flags) = self.meta_at(cid);
        if (flags & COMMIT_FLAG_SATURATED) != 0 {
            return true;
        }
        if n_words == 0 {
            return false;
        }
        let Some(slice) = w_off
            .checked_add(n_words)
            .and_then(|end| arena.get(w_off..end))
        else {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return true;
        };
        let nw = n_words as u64;
        let single_blk = (w_off >> super::WORDS_BLOCK_SHIFT)
            == ((w_off + n_words - 1) >> super::WORDS_BLOCK_SHIFT);
        if single_blk && !self.ensure_word_verified(w_off) {
            return true;
        }
        let last_blk = std::cell::Cell::new(if single_blk {
            w_off >> super::WORDS_BLOCK_SHIFT
        } else {
            usize::MAX
        });
        let has_all4 = |qgs: &[QueryGram; 4]| -> bool {
            qgs.iter().all(|qg| {
                let idx = ((qg.h32 * nw) >> 32) as usize;
                let w_abs = w_off + idx;
                let blk = w_abs >> super::WORDS_BLOCK_SHIFT;
                if blk != last_blk.get() {
                    if !self.ensure_word_verified(w_abs) {
                        return true;
                    }
                    last_blk.set(blk);
                }
                (u64::from_le(slice[idx]) & qg.mask) == qg.mask
            })
        };
        path_set
            .specs
            .iter()
            .any(|s| has_all4(&s.dir_grams) || s.file_grams.as_ref().is_some_and(has_all4))
    }

    #[inline]
    pub(super) fn slice_matches_branches(
        &self,
        w_off: usize,
        n_words: usize,
        arena: &[u64],
        branches: &[Vec<super::probe::QueryGram>],
    ) -> bool {
        if n_words == 0 {
            return false;
        }
        let Some(slice) = w_off
            .checked_add(n_words)
            .and_then(|end| arena.get(w_off..end))
        else {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return true;
        };
        let nw = n_words as u64;
        let single_blk = (w_off >> super::WORDS_BLOCK_SHIFT)
            == ((w_off + n_words - 1) >> super::WORDS_BLOCK_SHIFT);
        if single_blk {
            if !self.ensure_word_verified(w_off) {
                return true;
            }
            'fast_branch: for br in branches {
                for qg in br {
                    let idx = ((qg.h32 * nw) >> 32) as usize;
                    if (u64::from_le(slice[idx]) & qg.mask) != qg.mask {
                        continue 'fast_branch;
                    }
                }
                return true;
            }
            return false;
        }
        let mut last_blk = usize::MAX;
        'branch: for br in branches {
            for qg in br {
                let idx = ((qg.h32 * nw) >> 32) as usize;
                let w_abs = w_off + idx;
                let blk = w_abs >> super::WORDS_BLOCK_SHIFT;
                if blk != last_blk {
                    if !self.ensure_word_verified(w_abs) {
                        return true;
                    }
                    last_blk = blk;
                }
                if (u64::from_le(slice[idx]) & qg.mask) != qg.mask {
                    continue 'branch;
                }
            }
            return true;
        }
        false
    }

    #[inline]
    pub(super) fn slice_matches_probe(
        &self,
        w_off: usize,
        n_words: usize,
        arena: &[u64],
        cp: &CompiledProbe,
    ) -> bool {
        self.slice_matches_branches(w_off, n_words, arena, &cp.branches)
    }

    #[inline]
    pub(super) fn probe_matches_commit_content(
        &self,
        w_off: usize,
        n_words: usize,
        flags: u16,
        arena: &[u64],
        cp: &CompiledProbe,
    ) -> bool {
        if (flags & COMMIT_FLAG_CONTENT_SAT) != 0 {
            return true;
        }
        if cp.uses_short && (flags & (COMMIT_FLAG_SHORT_SKIP | COMMIT_FLAG_MERGE)) != 0 {
            return match cp.long_only_branches {
                Some(ref lb) => self.slice_matches_branches(w_off, n_words, arena, lb),
                None => true,
            };
        }
        self.slice_matches_branches(w_off, n_words, arena, &cp.branches)
    }

    #[inline]
    pub(super) fn commit_within_ts_bounds(&self, cid: usize) -> bool {
        if self.min_commit_ts.is_none() && self.max_commit_ts.is_none() {
            return true;
        }
        let (_, _, ts) = self.graph_at(cid);
        self.min_commit_ts.is_none_or(|lo| ts >= lo) && self.max_commit_ts.is_none_or(|hi| ts <= hi)
    }

    /// `0` = excluded, `1` = candidate match, `2` = Bloom/meta missed and retained ONLY for `rename_warn_mask`.
    #[inline]
    pub(super) fn commit_match_kind(
        &self,
        cid: usize,
        arena: &[u64],
        probe: Option<&CompiledProbe>,
        include_merges: bool,
        icase_regex: bool,
    ) -> u8 {
        let (w_off, n_words, flags) = self.meta_at(cid);
        let is_merge = (flags & COMMIT_FLAG_MERGE) != 0;
        if is_merge && (self.exclude_merges || !include_merges) {
            return 0;
        }
        if self.only_merges && !is_merge {
            return 0;
        }
        if !self.commit_within_ts_bounds(cid) {
            return 0;
        }
        let mut meta_missed = false;
        if let Some(ref mp) = self.meta_probe
            && (flags & (COMMIT_FLAG_SATURATED | super::COMMIT_FLAG_META_SAT)) == 0
            && (!self.meta_icase || (flags & COMMIT_FLAG_ICASE_FOLD) == 0)
            && !self.slice_matches_probe(w_off, n_words, arena, mp)
        {
            if (flags & self.rename_warn_mask) == 0 {
                return 0;
            }
            meta_missed = true;
        }
        if is_merge {
            return 1;
        }
        if (flags & COMMIT_FLAG_SATURATED) != 0
            || (icase_regex && (flags & COMMIT_FLAG_ICASE_FOLD) != 0)
        {
            return 1;
        }
        let Some(cp) = probe else {
            return if meta_missed { 2 } else { 1 };
        };
        if self.probe_matches_commit_content(w_off, n_words, flags, arena, cp) {
            return if meta_missed { 2 } else { 1 };
        }
        if (flags & self.rename_warn_mask) != 0 {
            2
        } else {
            0
        }
    }

    #[inline]
    pub(super) fn commit_matches(
        &self,
        cid: usize,
        arena: &[u64],
        probe: Option<&CompiledProbe>,
        include_merges: bool,
        icase_regex: bool,
    ) -> bool {
        self.commit_match_kind(cid, arena, probe, include_merges, icase_regex) != 0
    }
}
