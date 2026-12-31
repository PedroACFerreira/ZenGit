//! Zero-copy `ZGITIDX1` `mmap` reader, lazy `64 KiB`/`4 KiB` NH-SipHash block verification, table
//! accessors, and single-commit 9-domain Bloom match predicates.

use std::{
    cell::Cell,
    cmp::{Ordering, Reverse},
    collections::BinaryHeap,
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
    auth::{cache_secret_for_file, keyed_fast_hash64, sidecar_body_tag},
    log_engine::FilterSpec,
    needle::NeedlePlan,
    odb::{Oid20, ZERO_OID},
    sys::{
        heal_cache_permissions, le_u32, le_u64, maintain_walk_sidecar, open_private_ro,
        open_private_ro_meta, touch_cache_daily,
    },
};

use super::{
    COMMIT_FLAG_BIN_ASCII, COMMIT_FLAG_CONTENT_SAT, COMMIT_FLAG_COPY_HEAVY,
    COMMIT_FLAG_DIFF_LINE_SKIP, COMMIT_FLAG_HAS_COPIES, COMMIT_FLAG_HAS_RENAMES,
    COMMIT_FLAG_ICASE_FOLD, COMMIT_FLAG_MERGE, COMMIT_FLAG_META_SAT, COMMIT_FLAG_MOD_COPY_SRC,
    COMMIT_FLAG_RENAME_HEAVY, COMMIT_FLAG_SATURATED, COMMIT_FLAG_SHORT_SKIP, CORE_BLOCK_BYTES,
    CORE_BLOCK_SHIFT, FORMAT_VERSION, HEADER_LEN, MAGIC, NONE_CID, PARENT_UNINDEXED_BIT,
    REPO_FLAG_CLOCK_SKEW, REPO_FLAG_MAIN_WALK_LINEAR, RepoContext, TS34_MASK, WALK_MAGIC,
    WORDS_BLOCK_SHIFT, WORDS_BLOCK_U64, bit_set,
    cache::{check_zgmeta_status, write_repo_meta_sidecar},
    header_tag,
    probe::{CheapProbeTracker, CompiledProbe, PathSet, QueryGram, compile_probe},
    table_offsets,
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
    pub(super) header_tag: u64,
    pub(super) core_tag: u64,
    pub(super) words_tag: u64,
    pub(crate) cg_fp: u32,
    pub(crate) shallow_fp: u32,
    pub repo_flags: u32,
    pub rename_warn_mask: u16,
    maintenance_flags: u8,
    pub(super) copy_detection: bool,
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
    ctags_off: usize,
    btags_off: usize,
    num_core_blocks: usize,
    num_blocks: usize,
    verified_core_blocks: Box<[AtomicU64]>,
    verified_blocks: Vec<AtomicU64>,
    ctags_state: AtomicU8,
    core_state: AtomicU8,
    btags_state: AtomicU8,
    pub(super) corrupt_block: AtomicBool,
    pub(super) wt_walk_cache: OnceLock<Option<(Oid20, Vec<usize>)>>,
}

#[cfg(unix)]
fn advise_words_region(mmap: &[u8], words_off: usize, words_end: usize, advice: libc::c_int) {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let pg = if ps > 0 { ps as usize } else { 4096 };
    let start = (words_off + pg - 1) & !(pg - 1);
    if words_end > start && words_end <= mmap.len() {
        unsafe {
            let _ = libc::madvise(
                mmap.as_ptr().add(start) as *mut libc::c_void,
                words_end - start,
                advice,
            );
        }
    }
}

impl MappedIndex {
    pub fn open(path: &Path) -> Option<Self> {
        let (file, file_meta) = open_private_ro_meta(path)?;
        let mmap = unsafe { Mmap::map(&file) }.ok()?;
        if mmap.len() < HEADER_LEN || &mmap[0..8] != MAGIC || le_u32(&mmap, 8) != FORMAT_VERSION {
            return None;
        }
        let (num_commits, head_walk_len, bitset_words_len) =
            (le_u32(&mmap, 12) as usize, le_u32(&mmap, 16) as usize, le_u32(&mmap, 20) as usize);
        let head_oid: Oid20 = mmap[24..44].try_into().ok()?;
        if num_commits == 0 || head_walk_len == 0 || head_oid == ZERO_OID {
            return None;
        }
        let (hdr_tag, core_tag, words_tag) =
            (le_u64(&mmap, 44), le_u64(&mmap, 52), le_u64(&mmap, 60));
        let (cg_fp, repo_flags, shallow_fp) =
            (le_u32(&mmap, 68), le_u32(&mmap, 72), le_u32(&mmap, 76));
        let secret = cache_secret_for_file(path)?;
        if hdr_tag
            != header_tag(
                &secret,
                (num_commits, head_walk_len, bitset_words_len),
                &head_oid,
                (core_tag, words_tag),
                (cg_fp, repo_flags, shallow_fp),
            )
        {
            return None;
        }

        let oids_off = HEADER_LEN;
        let (meta_off, graph_off, walk_off, words_off) = table_offsets(num_commits, head_walk_len)?;
        let core_len = words_off.checked_sub(oids_off)?;
        let num_core_blocks = core_len.div_ceil(CORE_BLOCK_BYTES);
        let num_blocks = bitset_words_len.div_ceil(WORDS_BLOCK_U64);
        let ctags_off = words_off.checked_add(bitset_words_len.checked_mul(8)?)?;
        let btags_off = ctags_off.checked_add(num_core_blocks.checked_mul(8)?)?;
        if mmap.len() != btags_off.checked_add(num_blocks.checked_mul(8)?)? {
            return None;
        }
        let mut maintenance_flags = 0u8;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let bad_dir = path.parent().is_some_and(|dir| {
                std::fs::symlink_metadata(dir).is_ok_and(|dm| {
                    dm.file_type().is_dir()
                        && dm.uid() == crate::sys::euid()
                        && (dm.permissions().mode() & 0o077) != 0
                        && crate::sys::is_dedicated_zgit_cache_dir(dir, &dm)
                })
            });
            if (file_meta.permissions().mode() & 0o077) != 0 || bad_dir {
                maintenance_flags |= MAINT_NEEDS_PERM_HEAL;
            }
        }
        if file_meta.modified().ok().is_some_and(|m| {
            SystemTime::now().duration_since(m).unwrap_or_default() >= Duration::from_secs(86_400)
        }) {
            maintenance_flags |= MAINT_NEEDS_DAILY_TOUCH;
        }
        let (external_write, has_v2_meta) = check_zgmeta_status(path, &file_meta);
        if !has_v2_meta || external_write {
            maintenance_flags |= MAINT_MISSING_ZGMETA;
        }
        let out = Self {
            mmap,
            secret,
            num_commits,
            head_walk_len,
            bitset_words_len,
            head_oid,
            header_tag: hdr_tag,
            core_tag,
            words_tag,
            cg_fp,
            shallow_fp,
            repo_flags,
            rename_warn_mask: COMMIT_FLAG_RENAME_HEAVY,
            maintenance_flags,
            copy_detection: false,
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
            ctags_off,
            btags_off,
            num_core_blocks,
            num_blocks,
            verified_core_blocks: (0..num_core_blocks.div_ceil(64))
                .map(|_| AtomicU64::new(0))
                .collect(),
            verified_blocks: (0..num_blocks.div_ceil(64)).map(|_| AtomicU64::new(0)).collect(),
            ctags_state: AtomicU8::new(0),
            core_state: AtomicU8::new(0),
            btags_state: AtomicU8::new(0),
            corrupt_block: AtomicBool::new(false),
            wt_walk_cache: OnceLock::new(),
        };
        (!external_write || out.verify_words()).then_some(out)
    }

    #[inline]
    pub(super) fn run_warm_housekeeping(&self, repo: &RepoContext, cp: &Path) {
        if repo.head_oid.is_some_and(|h| h != self.head_oid)
            && let Some(wp) = repo.worktree_walk_path()
        {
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

    #[inline]
    fn record_verify(&self, state: &AtomicU8, ok: bool) -> bool {
        state.store(if ok { 1 } else { 2 }, AtomicOrdering::Release);
        if !ok {
            self.corrupt_block.store(true, AtomicOrdering::Release);
        }
        ok
    }

    #[cold]
    #[inline(never)]
    fn verify_ctags_slow(&self) -> bool {
        let ok = keyed_fast_hash64(&self.secret, &self.mmap[self.ctags_off..self.btags_off])
            == self.core_tag;
        self.record_verify(&self.ctags_state, ok)
    }

    #[inline]
    pub(super) fn ensure_ctags_verified(&self) -> bool {
        match self.ctags_state.load(AtomicOrdering::Acquire) {
            1 => true,
            2 => false,
            _ => self.verify_ctags_slow(),
        }
    }

    #[cold]
    #[inline(never)]
    fn verify_core_block_slow(&self, blk: usize) -> bool {
        if blk >= self.num_core_blocks || self.has_corrupt_block() || !self.ensure_ctags_verified()
        {
            return false;
        }
        let core_len = self.words_off - self.oids_off;
        let start = blk * CORE_BLOCK_BYTES;
        let end = (start + CORE_BLOCK_BYTES).min(core_len);
        let bytes = &self.mmap[self.oids_off + start..self.oids_off + end];
        if keyed_fast_hash64(&self.secret, bytes) != le_u64(&self.mmap, self.ctags_off + blk * 8) {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return false;
        }
        self.verified_core_blocks[blk >> 6].fetch_or(1u64 << (blk & 63), AtomicOrdering::Release);
        true
    }

    #[inline]
    fn core_block_is_verified(&self, blk: usize) -> bool {
        (self.verified_core_blocks[blk >> 6].load(AtomicOrdering::Acquire) & (1u64 << (blk & 63)))
            != 0
            || self.verify_core_block_slow(blk)
    }

    #[inline]
    fn core_span_verified(&self, abs_off: usize, len: usize) -> bool {
        match self.core_state.load(AtomicOrdering::Acquire) {
            1 => return true,
            2 => return false,
            _ => {}
        }
        if self.has_corrupt_block() {
            return false;
        }
        if len == 0
            || abs_off < self.oids_off
            || abs_off.checked_add(len).is_none_or(|end| end > self.words_off)
        {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return false;
        }
        let rel = abs_off - self.oids_off;
        let blk0 = rel >> CORE_BLOCK_SHIFT;
        let blk1 = (rel + len - 1) >> CORE_BLOCK_SHIFT;
        self.core_block_is_verified(blk0) && (blk0 == blk1 || self.core_block_is_verified(blk1))
    }

    #[cold]
    #[inline(never)]
    fn verify_core_slow(&self) -> bool {
        if self.has_corrupt_block() || !self.ensure_ctags_verified() {
            return self.record_verify(&self.core_state, false);
        }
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
        let ok = (0..self.num_core_blocks).all(|blk| self.core_block_is_verified(blk));
        self.record_verify(&self.core_state, ok)
    }

    #[inline]
    pub fn ensure_core_verified(&self) -> bool {
        match self.core_state.load(AtomicOrdering::Acquire) {
            1 => true,
            2 => false,
            _ => self.verify_core_slow(),
        }
    }

    #[inline]
    pub(super) fn advise_words_sequential(&self) {
        #[cfg(unix)]
        if self.ctags_off > self.words_off {
            advise_words_region(&self.mmap, self.words_off, self.ctags_off, libc::MADV_SEQUENTIAL);
        }
    }

    #[cold]
    #[inline(never)]
    fn verify_btags_slow(&self) -> bool {
        let ok = keyed_fast_hash64(&self.secret, &self.mmap[self.btags_off..]) == self.words_tag;
        self.record_verify(&self.btags_state, ok)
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
        let bytes = &self.mmap[self.words_off + word_start * 8..self.words_off + word_end * 8];
        if keyed_fast_hash64(&self.secret, bytes) != le_u64(&self.mmap, self.btags_off + blk * 8) {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return false;
        }
        self.verified_blocks[blk >> 6].fetch_or(1u64 << (blk & 63), AtomicOrdering::Release);
        true
    }

    #[inline]
    fn block_is_verified(&self, blk: usize) -> bool {
        (self.verified_blocks[blk >> 6].load(AtomicOrdering::Acquire) & (1u64 << (blk & 63))) != 0
            || self.verify_block_slow(blk)
    }

    #[inline]
    pub(super) fn ensure_word_verified(&self, abs_word_idx: usize) -> bool {
        let blk = abs_word_idx >> WORDS_BLOCK_SHIFT;
        if blk >= self.num_blocks {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return false;
        }
        self.block_is_verified(blk)
    }

    pub fn verify_words(&self) -> bool {
        if self.has_corrupt_block() || !self.ensure_core_verified() || !self.ensure_btags_verified()
        {
            return false;
        }
        #[cfg(unix)]
        if self.bitset_words_len >= 131_072 {
            advise_words_region(&self.mmap, self.words_off, self.ctags_off, libc::MADV_SEQUENTIAL);
        }
        (0..self.num_blocks).all(|blk| self.block_is_verified(blk))
    }

    pub fn with_query_policy(mut self, p: QueryPolicy<'_>) -> Self {
        let heavy =
            COMMIT_FLAG_RENAME_HEAVY | if p.copy_detection { COMMIT_FLAG_COPY_HEAVY } else { 0 };
        let any =
            COMMIT_FLAG_HAS_RENAMES | if p.copy_detection { COMMIT_FLAG_HAS_COPIES } else { 0 };
        self.rename_warn_mask = if p.explicit_no_renames {
            0
        } else if p.custom_rename_limit {
            heavy | any
        } else {
            heavy
        };
        self.copy_detection = p.copy_detection;
        self.meta_probe = p.meta_plan.and_then(compile_probe);
        (self.meta_icase, self.exclude_merges, self.only_merges) =
            (p.meta_icase, p.exclude_merges, p.only_merges);
        (self.min_commit_ts, self.max_commit_ts) = (p.min_commit_ts, p.max_commit_ts);
        self
    }

    pub fn num_commits(&self) -> usize {
        self.num_commits
    }

    pub fn file_len(&self) -> usize {
        self.mmap.len()
    }

    pub fn has_current_walk(&self, repo: &RepoContext, head_oid: &Oid20) -> bool {
        (self.head_oid == *head_oid && self.head_walk_len > 0)
            || ((self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0
                && self.lookup_oid(head_oid).is_some_and(|c| self.graph_gen_at(c).3 > 0))
            || self.read_worktree_walk(repo, head_oid).is_some()
    }

    pub fn total_words(&self) -> usize {
        self.bitset_words_len
    }

    pub fn head_commit_ts(&self, repo: &RepoContext, head_oid: &Oid20) -> Option<u64> {
        let ts = self.graph_at(*self.cached_walk_prefix(repo, head_oid, 1)?.first()?).2;
        (!self.has_corrupt_block()).then_some(ts)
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
        let Some(cids) = self.cached_walk_prefix(repo, head_oid, window) else { return false };
        let (probe, words, mut hits) = (compile_probe(spec.needle), self.words_slice(), 0usize);
        cids.into_iter().any(|cid| {
            let matched = path_set.is_none_or(|ps| self.commit_matches_path_set(cid, words, ps))
                && self.commit_matches(
                    cid,
                    words,
                    probe.as_ref(),
                    spec.include_merges,
                    spec.icase_regex,
                );
            hits += usize::from(matched);
            hits >= need
        })
    }

    pub(super) fn cached_walk_prefix(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        limit: usize,
    ) -> Option<Vec<usize>> {
        if self.head_oid == *head_oid && self.head_walk_len > 0 {
            (0..self.head_walk_len.min(limit)).map(|p| self.walk_cid_at(p)).collect()
        } else {
            let v = self.read_worktree_walk(repo, head_oid)?;
            Some(v[..v.len().min(limit)].to_vec())
        }
    }

    #[inline]
    pub(super) fn cached_walk_cids(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
    ) -> Option<Vec<usize>> {
        self.cached_walk_prefix(repo, head_oid, usize::MAX)
    }

    #[inline]
    pub(super) fn checked_cid(&self, raw: u32) -> Option<usize> {
        let c = raw as usize;
        (c < self.num_commits).then_some(c)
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
            out.push(self.checked_oid_at(cur_cid)?);
            let (p0, p1, _) = self.graph_at(cur_cid);
            if p1 != NONE_CID || (p0 & PARENT_UNINDEXED_BIT) != 0 {
                return None;
            }
            if p0 == NONE_CID {
                return Some(out);
            }
            cur_cid = self.checked_cid(p0)?;
        }
        None
    }

    fn resolve_in_memory_walk_cids(&self, expected_head: &Oid20) -> Option<Vec<usize>> {
        if !self.ensure_core_verified() {
            return None;
        }
        let head_cid = self.lookup_oid(expected_head)?;
        let main_linear = (self.repo_flags & REPO_FLAG_MAIN_WALK_LINEAR) != 0;
        if main_linear
            && self.head_walk_len > 0
            && let Some(pos) =
                (0..self.head_walk_len).find(|&p| self.walk_cid_at(p) == Some(head_cid))
        {
            return (pos..self.head_walk_len).map(|p| self.walk_cid_at(p)).collect();
        }
        let main_head_cid = (self.head_walk_len > 0).then(|| self.walk_cid_at(0)).flatten();
        let (mut cur_cid, mut prefix_cids, mut min_prefix_ts) =
            (head_cid, Vec::with_capacity(64), u64::MAX);
        for _ in 0..=self.num_commits {
            if Some(cur_cid) == main_head_cid {
                if main_linear || min_prefix_ts >= self.graph_at(cur_cid).2 {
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
            cur_cid = self.checked_cid(p0)?;
        }
        if (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0 {
            return None;
        }
        let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
        let mut pq = BinaryHeap::from([(self.graph_at(head_cid).2, Reverse(0u64), head_cid)]);
        bit_set(&mut seen, head_cid);
        let (mut seq, mut out) =
            (0u64, Vec::with_capacity(self.head_walk_len.min(self.num_commits)));
        while let Some((_, _, cid)) = pq.pop() {
            out.push(cid);
            let (p0, p1, _) = self.graph_at(cid);
            if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                return None;
            }
            for p in [p0, p1] {
                if p != NONE_CID {
                    let pc = self.checked_cid(p)?;
                    if bit_set(&mut seen, pc) {
                        seq += 1;
                        pq.push((self.graph_at(pc).2, Reverse(seq), pc));
                    }
                }
            }
        }
        (!out.is_empty()).then_some(out)
    }

    fn read_worktree_walk(&self, repo: &RepoContext, expected_head: &Oid20) -> Option<&[usize]> {
        let cached = self.wt_walk_cache.get_or_init(|| {
            if let Some(in_mem) = self.resolve_in_memory_walk_cids(expected_head) {
                return Some((*expected_head, in_mem));
            }
            let path = repo.walk_sidecar_path(expected_head)?;
            let mut bytes = Vec::new();
            open_private_ro(&path)?.take(64 * 1024 * 1024).read_to_end(&mut bytes).ok()?;
            if bytes.len() < 40 || &bytes[0..8] != WALK_MAGIC {
                return None;
            }
            let file_head: Oid20 = bytes[8..28].try_into().ok()?;
            let (payload_end, len) = (bytes.len() - 8, le_u32(&bytes, 28) as usize);
            let secret = cache_secret_for_file(&path)?;
            if file_head != *expected_head
                || len == 0
                || payload_end != 32usize.checked_add(len.checked_mul(20)?)?
                || sidecar_body_tag(&secret, &bytes[8..payload_end]) != le_u64(&bytes, payload_end)
                || !self.ensure_core_verified()
            {
                return None;
            }
            let cids = (0..len)
                .map(|k| self.lookup_oid(&bytes[32 + k * 20..52 + k * 20].try_into().ok()?))
                .collect::<Option<Vec<usize>>>()?;
            Some((file_head, cids))
        });
        cached.as_ref().filter(|(h, _)| h == expected_head).map(|(_, cids)| cids.as_slice())
    }

    pub fn main_walk_oids(&self) -> Vec<Oid20> {
        (0..self.head_walk_len)
            .filter_map(|p| self.walk_cid_at(p).and_then(|c| self.checked_oid_at(c)))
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
        let (probe, words) = (compile_probe(plan), self.words_slice());
        let mut tracker = CheapProbeTracker::default();
        for cid in cids {
            if !self.commit_matches(cid, words, probe.as_ref(), include_merges, icase_regex) {
                tracker.observe_cid(self, cid);
                if tracker.done() {
                    break;
                }
            }
        }
        tracker.finish().filter(|_| !self.has_corrupt_block())
    }

    pub fn cheapest_non_matching_oid_in_slice(
        &self,
        walked: &[Oid20],
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<Oid20> {
        self.cheapest_non_matching_from_cids(
            walked.iter().rev().take(256).filter_map(|o| self.lookup_oid(o)),
            plan,
            include_merges,
            icase_regex,
        )
    }

    #[inline]
    pub fn checked_oid_at(&self, cid: usize) -> Option<Oid20> {
        if cid >= self.num_commits || self.has_corrupt_block() {
            return None;
        }
        let s = self.oids_off + cid * 20;
        if !self.core_span_verified(s, 20) || self.has_corrupt_block() {
            return None;
        }
        self.mmap.get(s..s + 20)?.try_into().ok()
    }

    #[inline]
    pub fn oid_at(&self, idx: usize) -> Oid20 {
        if idx >= self.num_commits {
            return ZERO_OID;
        }
        let s = self.oids_off + idx * 20;
        if !self.core_span_verified(s, 20) {
            return ZERO_OID;
        }
        self.mmap[s..s + 20].try_into().unwrap_or(ZERO_OID)
    }

    #[inline]
    pub(super) fn walk_cid_at(&self, pos: usize) -> Option<usize> {
        if pos >= self.head_walk_len {
            return None;
        }
        let s = self.walk_off.checked_add(pos.checked_mul(4)?)?;
        if !self.core_span_verified(s, 4) {
            return None;
        }
        let cid = le_u32(self.mmap.get(s..s + 4)?, 0) as usize;
        (cid < self.num_commits).then_some(cid)
    }

    #[inline]
    pub(super) fn meta_at(&self, idx: usize) -> (usize, usize, u16) {
        if idx >= self.num_commits {
            return (0, 0, COMMIT_FLAG_SATURATED);
        }
        let s = self.meta_off + idx * 8;
        if !self.core_span_verified(s, 8) {
            return (0, 0, COMMIT_FLAG_SATURATED);
        }
        let Some(bytes) = self.mmap.get(s..s + 8) else {
            return (0, 0, COMMIT_FLAG_SATURATED);
        };
        let raw = le_u64(bytes, 0);
        let w_off = usize::try_from(raw & ((1u64 << 32) - 1)).unwrap_or(usize::MAX);
        let nw = usize::try_from((raw >> 32) & ((1u64 << 19) - 1)).unwrap_or(usize::MAX);
        (w_off, nw, (raw >> 51) as u16)
    }

    #[inline]
    pub(super) fn graph_gen_at(&self, idx: usize) -> (u32, u32, u64, u32) {
        const INVALID: (u32, u32, u64, u32) =
            (PARENT_UNINDEXED_BIT | NONE_CID, PARENT_UNINDEXED_BIT | NONE_CID, 0, 0);
        if idx >= self.num_commits {
            return INVALID;
        }
        let s = self.graph_off + idx * 16;
        if !self.core_span_verified(s, 16) {
            return INVALID;
        }
        let Some(bytes) = self.mmap.get(s..s + 16) else { return INVALID };
        let raw_ts_gen = le_u64(bytes, 8);
        (le_u32(bytes, 0), le_u32(bytes, 4), raw_ts_gen & TS34_MASK, (raw_ts_gen >> 34) as u32)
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
        if self.has_corrupt_block() {
            return None;
        }
        let (mut left, mut right) = (0usize, self.num_commits);
        while left < right {
            let mid = left + (right - left) / 2;
            let s = self.oids_off + mid * 20;
            if !self.core_span_verified(s, 20) {
                return None;
            }
            match self.mmap[s..s + 20].cmp(oid) {
                Ordering::Less => left = mid + 1,
                Ordering::Greater => right = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    #[inline]
    fn checked_commit_slice<'a>(
        &self,
        w_off: usize,
        n_words: usize,
        arena: &'a [u64],
    ) -> Result<(&'a [u64], bool), bool> {
        if n_words == 0 {
            return Err(false);
        }
        let Some(slice) = w_off.checked_add(n_words).and_then(|end| arena.get(w_off..end)) else {
            self.corrupt_block.store(true, AtomicOrdering::Release);
            return Err(true);
        };
        let single_blk =
            (w_off >> WORDS_BLOCK_SHIFT) == ((w_off + n_words - 1) >> WORDS_BLOCK_SHIFT);
        if single_blk && !self.ensure_word_verified(w_off) {
            return Err(true);
        }
        Ok((slice, single_blk))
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
        let (slice, single_blk) = match self.checked_commit_slice(w_off, n_words, arena) {
            Ok(pair) => pair,
            Err(res) => return res,
        };
        let nw = n_words as u64;
        let last_blk = Cell::new(if single_blk { w_off >> WORDS_BLOCK_SHIFT } else { usize::MAX });
        let has_all4 = |qgs: &[QueryGram; 4]| -> bool {
            qgs.iter().all(|qg| {
                let idx = ((qg.h32 * nw) >> 32) as usize;
                let w_abs = w_off + idx;
                let blk = w_abs >> WORDS_BLOCK_SHIFT;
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

    pub(super) fn any_commit_touches_dir_prefix(&self, dir_rel: &[u8]) -> bool {
        if self.has_corrupt_block() || !self.ensure_core_verified() {
            return true;
        }
        let qgs = super::probe::compile_path_grams4(
            crate::needle::DOM_PATH_DIR,
            super::probe::path_payloads4(dir_rel),
        );
        let arena = self.words_slice();
        (0..self.num_commits).any(|cid| {
            let (w_off, n_words, flags) = self.meta_at(cid);
            if (flags & COMMIT_FLAG_SATURATED) != 0 {
                return true;
            }
            let (slice, single_blk) = match self.checked_commit_slice(w_off, n_words, arena) {
                Ok(pair) => pair,
                Err(res) => return res,
            };
            let nw = n_words as u64;
            let last_blk =
                Cell::new(if single_blk { w_off >> WORDS_BLOCK_SHIFT } else { usize::MAX });
            qgs.iter().all(|qg| {
                let idx = ((qg.h32 * nw) >> 32) as usize;
                let w_abs = w_off + idx;
                let blk = w_abs >> WORDS_BLOCK_SHIFT;
                if blk != last_blk.get() {
                    if !self.ensure_word_verified(w_abs) {
                        return true;
                    }
                    last_blk.set(blk);
                }
                (u64::from_le(slice[idx]) & qg.mask) == qg.mask
            })
        })
    }

    #[inline]
    pub(super) fn slice_matches_branches(
        &self,
        w_off: usize,
        n_words: usize,
        arena: &[u64],
        branches: &[Vec<QueryGram>],
    ) -> bool {
        let (slice, single_blk) = match self.checked_commit_slice(w_off, n_words, arena) {
            Ok(pair) => pair,
            Err(res) => return res,
        };
        let nw = n_words as u64;
        if single_blk {
            return branches.iter().any(|br| {
                br.iter().all(|qg| {
                    (u64::from_le(slice[((qg.h32 * nw) >> 32) as usize]) & qg.mask) == qg.mask
                })
            });
        }
        let mut last_blk = usize::MAX;
        'branch: for br in branches {
            for qg in br {
                let idx = ((qg.h32 * nw) >> 32) as usize;
                let w_abs = w_off + idx;
                let blk = w_abs >> WORDS_BLOCK_SHIFT;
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
        if (flags & COMMIT_FLAG_CONTENT_SAT) != 0
            || (!cp.ascii_printable && (flags & COMMIT_FLAG_BIN_ASCII) != 0)
        {
            return true;
        }
        let need_long_only = (flags & COMMIT_FLAG_MERGE) != 0
            || (cp.uses_diff_g4 && (flags & COMMIT_FLAG_DIFF_LINE_SKIP) != 0)
            || (cp.uses_short && !cp.uses_diff_g4 && (flags & COMMIT_FLAG_SHORT_SKIP) != 0);
        let base_hit = if need_long_only {
            if cp.uses_short || cp.uses_diff_g4 {
                cp.long_only_branches
                    .as_ref()
                    .is_none_or(|lb| self.slice_matches_branches(w_off, n_words, arena, lb))
            } else {
                self.slice_matches_branches(w_off, n_words, arena, &cp.branches)
            }
        } else if cp.uses_short && (flags & COMMIT_FLAG_SHORT_SKIP) != 0 {
            cp.diff_g4_branches
                .as_ref()
                .is_none_or(|db| self.slice_matches_branches(w_off, n_words, arena, db))
        } else {
            self.slice_matches_branches(w_off, n_words, arena, &cp.branches)
        };
        base_hit
            || (self.copy_detection
                && (flags & COMMIT_FLAG_MOD_COPY_SRC) != 0
                && cp
                    .copy_g4_branches
                    .as_ref()
                    .is_none_or(|cb| self.slice_matches_branches(w_off, n_words, arena, cb)))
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
        if (is_merge && (self.exclude_merges || !include_merges))
            || (self.only_merges && !is_merge)
            || !self.commit_within_ts_bounds(cid)
        {
            return 0;
        }
        let mut meta_missed = false;
        if let Some(ref mp) = self.meta_probe
            && (flags & (COMMIT_FLAG_SATURATED | COMMIT_FLAG_META_SAT)) == 0
            && (!self.meta_icase || (flags & COMMIT_FLAG_ICASE_FOLD) == 0)
            && !self.slice_matches_probe(w_off, n_words, arena, mp)
        {
            if (flags & self.rename_warn_mask) == 0 {
                return 0;
            }
            meta_missed = true;
        }
        if is_merge
            || (flags & COMMIT_FLAG_SATURATED) != 0
            || (icase_regex && (flags & COMMIT_FLAG_ICASE_FOLD) != 0)
        {
            return 1;
        }
        let ok_kind = if meta_missed { 2 } else { 1 };
        match probe {
            None => ok_kind,
            Some(cp) if self.probe_matches_commit_content(w_off, n_words, flags, arena, cp) => {
                ok_kind
            }
            Some(_) if (flags & self.rename_warn_mask) != 0 => 2,
            Some(_) => 0,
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
