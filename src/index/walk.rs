//! Zero-spawn `HEAD`, revision-range, `--all`/`--branches`/`--tags`/`--remotes`, and
//! `TREESAME`-simplified `-- <pathspecs>` walks over `ZGITIDX1`.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, hash_map::Entry},
    ffi::OsString,
};

use crate::{
    log_engine::FilterSpec,
    needle::{DIFF_META_PATH_ADD, NeedlePlan, diff_meta_path_grams4},
    odb::{GitOdb, Oid20, ZERO_OID, parse_hex_oid},
};

use super::{
    COMMIT_FLAG_MERGE, COMMIT_FLAG_SATURATED, MappedIndex, NONE_CID, PARENT_UNINDEXED_BIT,
    REPO_FLAG_CLOCK_SKEW, RepoContext,
    probe::{CheapProbeTracker, PathSet, QueryGram, compile_probe, compile_query_gram},
    reach::trees_same_on_path_set_memo,
    refs::{for_each_dwim_candidate, for_each_other_worktree_head, resolve_dwim_candidate},
    weighted_cand_words,
};

pub struct FilteredHeadWalk {
    pub candidates: Vec<Oid20>,
    pub cand_words: usize,
    pub fallback_probe: Option<Oid20>,
    pub warn_only_oids: Vec<Oid20>,
    pub any_real_rename_heavy: bool,
}

pub enum PathWalkResult {
    Filtered(Vec<Oid20>, usize, Option<Oid20>),
    PreferNativeBdat,
    FallbackStage1,
}

struct ParsedGraphWalkRevs {
    pos_cids: Vec<usize>,
    neg_cids: Vec<usize>,
    first_parent: bool,
    reverse: bool,
    no_merges: bool,
    full_history: bool,
    follow: bool,
    saw_rev_gen: bool,
}

type PathEntryMemo = HashMap<(Oid20, usize), Option<(u32, Oid20)>>;

impl MappedIndex {
    pub fn estimate_head_hit_permille(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<u32> {
        let sample = self.cached_walk_prefix(repo, head_oid, 512)?;
        if sample.is_empty() {
            return None;
        }
        let probe = compile_probe(plan);
        let words = self.words_slice();
        let hits = sample
            .iter()
            .filter(|&&cid| {
                self.commit_matches(cid, words, probe.as_ref(), include_merges, icase_regex)
            })
            .count();
        Some(((hits * 1000) / sample.len()) as u32)
    }

    #[inline]
    fn prefetch_words_for_cid(&self, words: &[u64], cid: usize) {
        #[cfg(target_arch = "x86_64")]
        if cid < self.num_commits {
            let (w_off, nw, _) = self.meta_at(cid);
            if nw > 0
                && let Some(first_word) = words.get(w_off)
            {
                // SAFETY: `_mm_prefetch` is a non-faulting CPU cache hint; `first_word` is a
                // bounds-checked reference inside `self.mmap`.
                unsafe {
                    core::arch::x86_64::_mm_prefetch(
                        std::ptr::from_ref(first_word).cast::<i8>(),
                        core::arch::x86_64::_MM_HINT_T0,
                    );
                }
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (words, cid);
    }

    fn filter_cids_with_stats<I, P>(
        &self,
        cids: I,
        peek_ahead: P,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<FilteredHeadWalk>
    where
        I: Iterator<Item = Option<usize>>,
        P: Fn(usize) -> Option<usize>,
    {
        if self.has_corrupt_block() || !self.ensure_core_verified() {
            return None;
        }
        let probe = compile_probe(plan);
        let words = self.words_slice();
        let monotonic_min_ts = ((self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0)
            .then_some(self.min_commit_ts)
            .flatten();
        let mut out = Vec::new();
        let mut warn_only_oids = Vec::new();
        let mut any_real_rename_heavy = false;
        let mut cand_words = 0usize;
        let mut tracker = CheapProbeTracker::default();
        for (step, cid_opt) in cids.enumerate() {
            let cid = cid_opt?;
            if let Some(fcid) = peek_ahead(step + 8) {
                self.prefetch_words_for_cid(words, fcid);
            }
            if let Some(min_ts) = monotonic_min_ts
                && self.graph_at(cid).2 < min_ts
            {
                break;
            }
            match self.commit_match_kind(cid, words, probe.as_ref(), include_merges, icase_regex) {
                0 => {
                    if out.len() == warn_only_oids.len() {
                        tracker.observe_cid(self, cid);
                    }
                }
                kind => {
                    let (_, nw, fl) = self.meta_at(cid);
                    cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                    let oid = self.oid_at(cid);
                    if kind == 2 {
                        warn_only_oids.push(oid);
                    } else if (fl & self.rename_warn_mask) != 0 {
                        any_real_rename_heavy = true;
                    }
                    out.push(oid);
                }
            }
        }
        (!self.has_corrupt_block()).then(|| FilteredHeadWalk {
            fallback_probe: (out.is_empty() || out.len() == warn_only_oids.len())
                .then(|| tracker.finish())
                .flatten(),
            candidates: out,
            cand_words,
            warn_only_oids,
            any_real_rename_heavy,
        })
    }

    pub fn filter_main_walk_with_stats(
        &self,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<FilteredHeadWalk> {
        self.filter_cids_with_stats(
            (0..self.head_walk_len).map(|pos| self.walk_cid_at(pos)),
            |fpos| {
                (fpos < self.head_walk_len)
                    .then(|| self.walk_cid_at(fpos))
                    .flatten()
            },
            plan,
            include_merges,
            icase_regex,
        )
    }

    pub fn count_cached_head_walk(&self, repo: &RepoContext, head_oid: &Oid20) -> Option<usize> {
        if self.has_corrupt_block() || self.min_commit_ts.is_some() || self.max_commit_ts.is_some()
        {
            return None;
        }
        if *head_oid == self.head_oid {
            if self.head_walk_len == 0 {
                return None;
            }
            if !self.exclude_merges && !self.only_merges {
                return Some(self.head_walk_len);
            }
            let mut cnt = 0usize;
            for pos in 0..self.head_walk_len {
                let cid = self.walk_cid_at(pos)?;
                let is_m = (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0;
                if (self.exclude_merges && is_m) || (self.only_merges && !is_m) {
                    continue;
                }
                cnt += 1;
            }
            return Some(cnt);
        }
        let cids = self.cached_walk_cids(repo, head_oid)?;
        if !self.exclude_merges && !self.only_merges {
            return Some(cids.len());
        }
        Some(
            cids.into_iter()
                .filter(|&cid| {
                    let is_m = (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0;
                    !(self.exclude_merges && is_m) && !(self.only_merges && !is_m)
                })
                .count(),
        )
    }

    pub fn filter_cached_head_walk(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<FilteredHeadWalk> {
        if *head_oid == self.head_oid {
            return self.filter_main_walk_with_stats(plan, include_merges, icase_regex);
        }
        let cids = self.cached_walk_cids(repo, head_oid)?;
        self.filter_cids_with_stats(
            cids.iter().copied().map(Some),
            |fpos| cids.get(fpos).copied(),
            plan,
            include_merges,
            icase_regex,
        )
    }

    fn collect_ref_generator_cids(&self, repo: &RepoContext, flag: &[u8]) -> Option<Vec<usize>> {
        let prefix = match flag {
            b"--all" => "refs/",
            b"--branches" => "refs/heads/",
            b"--tags" => "refs/tags/",
            b"--remotes" => "refs/remotes/",
            _ => return None,
        };
        if flag == b"--all" {
            for sub in ["refs/bisect", "refs/rewritten", "refs/worktree"] {
                if repo.git_dir.join(sub).exists() || repo.common_git_dir.join(sub).exists() {
                    return None;
                }
            }
        }
        let refs = repo.list_refs_under_prefix(prefix)?;
        let mut out = Vec::with_capacity(refs.len() + 2);
        let mut odb_opt: Option<GitOdb> = None;
        for (name, oid) in refs {
            if flag == b"--all"
                && (name.starts_with("refs/bisect/")
                    || name.starts_with("refs/rewritten/")
                    || name.starts_with("refs/worktree/"))
            {
                return None;
            }
            if let Some(cid) = self.lookup_oid(&oid) {
                out.push(cid);
                continue;
            }
            let odb = match &odb_opt {
                Some(o) => o,
                None => odb_opt.insert(GitOdb::open_with_verified_fp(
                    &repo.common_git_dir,
                    Some(self.cg_fp),
                )?),
            };
            let peeled = odb.peel_any_tag(&oid)?;
            if let Some(cid) = self.lookup_oid(&peeled) {
                out.push(cid);
            } else if odb.read_commit(&peeled).is_some() {
                return None;
            }
        }
        if flag == b"--all" {
            if let Some(h) = repo.head_oid.filter(|&o| o != ZERO_OID) {
                out.push(self.lookup_oid(&h)?);
            }
            for_each_other_worktree_head(repo, true, |hd| {
                out.push(self.lookup_oid(&hd)?);
                Some(())
            })?;
        }
        out.sort_unstable();
        out.dedup();
        Some(out)
    }

    fn parse_graph_walk_revs(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<ParsedGraphWalkRevs> {
        let mut first_parent = false;
        let mut reverse = false;
        let mut no_merges = false;
        let mut full_history = false;
        let mut follow = false;
        let mut not_mode = false;
        let mut saw_rev_gen = false;
        let mut pos_cids: Vec<usize> = Vec::new();
        let mut neg_cids: Vec<usize> = Vec::new();

        for arg in walk_args {
            let b = arg.as_encoded_bytes();
            if b == b"--first-parent" {
                first_parent = true;
                continue;
            }
            if b == b"--reverse" {
                reverse = !reverse;
                continue;
            }
            if b == b"--no-merges" {
                no_merges = true;
                continue;
            }
            if b == b"--full-history" {
                full_history = true;
                continue;
            }
            if b == b"--follow" {
                follow = true;
                full_history = true;
                continue;
            }
            if b == b"--not" {
                not_mode = !not_mode;
                continue;
            }
            if matches!(b, b"--all" | b"--branches" | b"--tags" | b"--remotes") {
                saw_rev_gen = true;
                let gen_cids = self.collect_ref_generator_cids(repo, b)?;
                if not_mode {
                    neg_cids.extend(gen_cids);
                } else {
                    pos_cids.extend(gen_cids);
                }
                continue;
            }
            if b.is_empty()
                || b.starts_with(b"-")
                || b.starts_with(b":")
                || b.windows(2)
                    .any(|w| w == b"^!" || w == b"^-" || w == b"@{" || w == b"^{")
            {
                return None;
            }
            if !had_dashdash && repo.work_base.join(arg).symlink_metadata().is_ok() {
                return None;
            }
            let s = std::str::from_utf8(b).ok()?;
            if let Some((lhs, rhs)) = s.split_once("...") {
                if not_mode || lhs.ends_with('.') || rhs.starts_with('.') || rhs.contains("..") {
                    return None;
                }
                let l_spec = if lhs.is_empty() { "HEAD" } else { lhs };
                let r_spec = if rhs.is_empty() { "HEAD" } else { rhs };
                let l_cid = self.resolve_rev_cid(repo, l_spec)?;
                let r_cid = self.resolve_rev_cid(repo, r_spec)?;
                let (_, _, bases) = self.symdiff_and_bases_cids(l_cid, r_cid)?;
                pos_cids.push(l_cid);
                pos_cids.push(r_cid);
                neg_cids.extend(bases);
            } else if let Some((lhs, rhs)) = s.split_once("..") {
                if lhs.ends_with('.') || rhs.starts_with('.') || rhs.contains("..") {
                    return None;
                }
                let l_spec = if lhs.is_empty() { "HEAD" } else { lhs };
                let r_spec = if rhs.is_empty() { "HEAD" } else { rhs };
                let l_cid = self.resolve_rev_cid(repo, l_spec)?;
                let r_cid = self.resolve_rev_cid(repo, r_spec)?;
                if not_mode {
                    pos_cids.push(l_cid);
                    neg_cids.push(r_cid);
                } else {
                    neg_cids.push(l_cid);
                    pos_cids.push(r_cid);
                }
            } else if let Some(neg_spec) = s.strip_prefix('^') {
                if neg_spec.is_empty() {
                    return None;
                }
                let cid = self.resolve_rev_cid(repo, neg_spec)?;
                if not_mode {
                    pos_cids.push(cid);
                } else {
                    neg_cids.push(cid);
                }
            } else {
                let cid = self.resolve_rev_cid(repo, s)?;
                if not_mode {
                    neg_cids.push(cid);
                } else {
                    pos_cids.push(cid);
                }
            }
        }
        Some(ParsedGraphWalkRevs {
            pos_cids,
            neg_cids,
            first_parent,
            reverse,
            no_merges,
            full_history,
            follow,
            saw_rev_gen,
        })
    }

    fn mark_uninteresting_ancestors(&self, neg_cids: &[usize]) -> Option<Vec<u64>> {
        let mut unint = vec![0u64; self.num_commits.div_ceil(64)];
        let mut bfs: Vec<usize> = Vec::new();
        for &nc in neg_cids {
            let w = nc >> 6;
            let m = 1u64 << (nc & 63);
            if (unint[w] & m) == 0 {
                unint[w] |= m;
                bfs.push(nc);
            }
        }
        while let Some(c) = bfs.pop() {
            let (p0, p1, _) = self.graph_at(c);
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
                    if (unint[w] & m) == 0 {
                        unint[w] |= m;
                        bfs.push(pc);
                    }
                }
            }
        }
        Some(unint)
    }

    pub fn filter_graph_walk(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
        spec: &FilterSpec<'_>,
        path_set: Option<&PathSet>,
    ) -> Option<(Vec<Oid20>, usize, Option<Oid20>, bool)> {
        let (plan, include_merges, icase_regex) =
            (spec.needle, spec.include_merges, spec.icase_regex);
        if self.has_corrupt_block() {
            return None;
        }
        let ParsedGraphWalkRevs {
            mut pos_cids,
            neg_cids,
            first_parent,
            reverse,
            no_merges,
            full_history: parsed_full_history,
            follow: parsed_follow,
            saw_rev_gen,
        } = self.parse_graph_walk_revs(repo, walk_args, had_dashdash)?;
        let follow = spec.follow || parsed_follow;
        let full_history = parsed_full_history || follow;

        if !neg_cids.is_empty() && (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0 {
            return None;
        }
        if pos_cids.is_empty() {
            if saw_rev_gen {
                return Some((Vec::new(), 0, None, false));
            }
            if !neg_cids.is_empty() {
                return None;
            }
            pos_cids.push(self.lookup_oid(&repo.head_oid?)?);
        }
        pos_cids.sort_unstable();
        pos_cids.dedup();
        if first_parent && pos_cids.len() != 1 {
            return None;
        }
        let tip_cid = pos_cids[0];

        let words_n = self.num_commits.div_ceil(64);
        let mut unint = Vec::new();
        let mut walk_cids: Vec<usize> = Vec::new();
        let mut saw_ts_tie = false;
        if first_parent && neg_cids.is_empty() {
            let mut cur = tip_cid;
            for _ in 0..=self.num_commits {
                walk_cids.push(cur);
                let (p0, _, _) = self.graph_at(cur);
                if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                    return None;
                }
                if p0 == NONE_CID {
                    break;
                }
                cur = p0 as usize;
                if cur >= self.num_commits {
                    return None;
                }
            }
            if walk_cids.len() > self.num_commits {
                return None;
            }
        } else {
            unint = self.mark_uninteresting_ancestors(&neg_cids)?;
            if first_parent {
                if (unint[tip_cid >> 6] & (1u64 << (tip_cid & 63))) == 0 {
                    let mut cur = tip_cid;
                    for _ in 0..=self.num_commits {
                        if (unint[cur >> 6] & (1u64 << (cur & 63))) != 0 {
                            break;
                        }
                        walk_cids.push(cur);
                        let (p0, _, cts) = self.graph_at(cur);
                        if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                            return None;
                        }
                        if p0 == NONE_CID {
                            break;
                        }
                        let pc = p0 as usize;
                        if pc >= self.num_commits {
                            return None;
                        }
                        let (_, _, pts) = self.graph_at(pc);
                        if pts > cts {
                            return None;
                        }
                        cur = pc;
                    }
                    if walk_cids.len() > self.num_commits {
                        return None;
                    }
                }
            } else {
                let mut seen = vec![0u64; words_n];
                let mut heap: BinaryHeap<(u64, usize)> = BinaryHeap::new();
                for &tc in &pos_cids {
                    let bit = 1u64 << (tc & 63);
                    if (unint[tc >> 6] & bit) == 0 && (seen[tc >> 6] & bit) == 0 {
                        seen[tc >> 6] |= bit;
                        let (_, _, ts) = self.graph_at(tc);
                        heap.push((ts, tc));
                    }
                }
                while let Some((ts, cid)) = heap.pop() {
                    if heap.peek().is_some_and(|&(next_ts, _)| next_ts == ts) {
                        saw_ts_tie = true;
                    }
                    walk_cids.push(cid);
                    let (p0, p1, cts) = self.graph_at(cid);
                    if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                        return None;
                    }
                    for p in [p0, p1] {
                        if p != NONE_CID {
                            let pc = p as usize;
                            if pc >= self.num_commits {
                                return None;
                            }
                            let (_, _, pts) = self.graph_at(pc);
                            if !neg_cids.is_empty() && pts > cts {
                                return None;
                            }
                            let bit = 1u64 << (pc & 63);
                            if (unint[pc >> 6] & bit) == 0 && (seen[pc >> 6] & bit) == 0 {
                                seen[pc >> 6] |= bit;
                                heap.push((pts, pc));
                            }
                        }
                    }
                }
            }
        }

        let eff_include_merges = !no_merges && include_merges;
        let had_commits = if no_merges {
            walk_cids
                .iter()
                .any(|&c| (self.meta_at(c).2 & COMMIT_FLAG_MERGE) == 0)
        } else {
            !walk_cids.is_empty()
        };
        let probe = compile_probe(plan);
        let words = self.words_slice();

        if follow {
            let ps = path_set?;
            if self.any_cid_may_follow_rename(repo, &walk_cids, ps, first_parent && !no_merges) {
                return None;
            }
        }

        if let Some(ps) = path_set {
            if first_parent {
                if !neg_cids.is_empty() {
                    for &cid in &walk_cids {
                        if (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0 {
                            let (p0, _, _) = self.graph_at(cid);
                            if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                                return None;
                            }
                            if p0 != NONE_CID {
                                let p0c = p0 as usize;
                                if p0c >= self.num_commits {
                                    return None;
                                }
                                let p0_unint = (unint[p0c >> 6] & (1u64 << (p0c & 63))) != 0;
                                if p0_unint && !neg_cids.contains(&p0c) {
                                    return None;
                                }
                            }
                        }
                    }
                }
                if reverse {
                    walk_cids.reverse();
                }
                let mut out = Vec::new();
                let mut cand_words = 0usize;
                for &cid in &walk_cids {
                    if no_merges && (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0 {
                        continue;
                    }
                    if self.commit_matches_path_set(cid, words, ps)
                        && self.commit_matches(
                            cid,
                            words,
                            probe.as_ref(),
                            eff_include_merges,
                            icase_regex,
                        )
                    {
                        let (_, nw, fl) = self.meta_at(cid);
                        cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                        out.push(self.oid_at(cid));
                    }
                }
                if self.has_corrupt_block() {
                    return None;
                }
                let fb_probe = out
                    .is_empty()
                    .then(|| {
                        self.cheapest_non_matching_from_cids(
                            walk_cids
                                .iter()
                                .copied()
                                .filter(|&c| {
                                    !no_merges || (self.meta_at(c).2 & COMMIT_FLAG_MERGE) == 0
                                })
                                .rev()
                                .take(256),
                            plan,
                            eff_include_merges,
                            icase_regex,
                        )
                    })
                    .flatten();
                return Some((out, cand_words, fb_probe, had_commits));
            }

            let mut any_merge = false;
            let mut merge_path_hits = 0usize;
            let mut cand_cids = Vec::new();
            for &cid in &walk_cids {
                let (_, _, fl) = self.meta_at(cid);
                if (fl & COMMIT_FLAG_MERGE) != 0 {
                    any_merge = true;
                    if self.commit_matches_path_set(cid, words, ps) {
                        merge_path_hits += 1;
                    }
                    continue;
                }
                if self.commit_matches_path_set(cid, words, ps)
                    && self.commit_matches(cid, words, probe.as_ref(), false, icase_regex)
                {
                    cand_cids.push(cid);
                }
            }
            if self.has_corrupt_block() {
                return None;
            }
            let can_treesame_walk =
                pos_cids.len() == 1 && !full_history && !self.only_merges && ps.exact;
            if !can_treesame_walk && eff_include_merges && merge_path_hits > 0 {
                return None;
            }
            let full_history_linear_only = full_history
                && (follow
                    || no_merges
                    || (!eff_include_merges && !self.only_merges && probe.is_some()));
            if cand_cids.is_empty()
                && (!eff_include_merges
                    || (merge_path_hits == 0 && (neg_cids.is_empty() || !any_merge)))
                && (!full_history || full_history_linear_only || !any_merge)
            {
                let fb_probe = self.cheapest_non_matching_from_cids(
                    walk_cids
                        .iter()
                        .copied()
                        .filter(|&c| !no_merges || (self.meta_at(c).2 & COMMIT_FLAG_MERGE) == 0)
                        .rev()
                        .take(256),
                    plan,
                    false,
                    icase_regex,
                );
                return Some((Vec::new(), 0, fb_probe, had_commits));
            }
            if !any_merge || full_history_linear_only {
                if cand_cids.len() > 1 && saw_ts_tie {
                    return None;
                }
                if reverse {
                    cand_cids.reverse();
                }
                let mut out = Vec::with_capacity(cand_cids.len());
                let mut cand_words = 0usize;
                for cid in cand_cids {
                    let (_, nw, fl) = self.meta_at(cid);
                    cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                    out.push(self.oid_at(cid));
                }
                return Some((out, cand_words, None, had_commits));
            }
            if can_treesame_walk {
                let mut cand_bits = vec![0u64; words_n];
                for &c in &cand_cids {
                    cand_bits[c >> 6] |= 1u64 << (c & 63);
                }
                let mut odb_lazy: Option<GitOdb> = None;
                let mut path_memo: PathEntryMemo = HashMap::new();
                let mut p0_oids = Vec::with_capacity(cand_cids.len());
                let mut p0_words = 0usize;
                let mut cur = tip_cid;
                let mut terminated = false;
                for _ in 0..=self.num_commits {
                    if !unint.is_empty() && (unint[cur >> 6] & (1u64 << (cur & 63))) != 0 {
                        terminated = true;
                        break;
                    }
                    let (p0, p1_raw, cts) = self.graph_at(cur);
                    let (_, nw, fl) = self.meta_at(cur);
                    let is_m = (fl & COMMIT_FLAG_MERGE) != 0;
                    if !is_m {
                        if (cand_bits[cur >> 6] & (1u64 << (cur & 63))) != 0 {
                            p0_words = p0_words.saturating_add(weighted_cand_words(nw, fl));
                            p0_oids.push(self.oid_at(cur));
                        }
                        if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                            return None;
                        }
                        if p0 == NONE_CID {
                            terminated = true;
                            break;
                        }
                        let pc = p0 as usize;
                        if pc >= self.num_commits {
                            return None;
                        }
                        let (_, _, pts) = self.graph_at(pc);
                        if pts > cts {
                            return None;
                        }
                        cur = pc;
                    } else {
                        if (p0 & PARENT_UNINDEXED_BIT) != 0
                            || (p1_raw & PARENT_UNINDEXED_BIT) != 0
                            || p0 == NONE_CID
                            || p1_raw == NONE_CID
                        {
                            return None;
                        }
                        let (p0c, p1c) = (p0 as usize, p1_raw as usize);
                        if p0c >= self.num_commits || p1c >= self.num_commits {
                            return None;
                        }
                        let p0_unint =
                            !unint.is_empty() && (unint[p0c >> 6] & (1u64 << (p0c & 63))) != 0;
                        let p1_unint =
                            !unint.is_empty() && (unint[p1c >> 6] & (1u64 << (p1c & 63))) != 0;
                        // Match Git's `relevant_commit(p)` (`(flags & (UNINTERESTING | BOTTOM)) != UNINTERESTING`):
                        // a direct negative range bottom (`neg_cids`) counts as relevant!
                        let rel0 = !p0_unint || neg_cids.contains(&p0c);
                        let rel1 = !p1_unint || neg_cids.contains(&p1c);
                        let same0 = if !self.commit_matches_path_set(cur, words, ps) {
                            true
                        } else {
                            let odb = match &odb_lazy {
                                Some(o) => o,
                                None => odb_lazy.insert(GitOdb::open_with_verified_fp(
                                    &repo.common_git_dir,
                                    Some(self.cg_fp),
                                )?),
                            };
                            let m_tree = odb.read_tree_oid_fast(&self.oid_at(cur))?;
                            let p0_tree = odb.read_tree_oid_fast(&self.oid_at(p0c))?;
                            trees_same_on_path_set_memo(odb, &m_tree, &p0_tree, ps, &mut path_memo)?
                        };
                        if rel0 && same0 {
                            let (_, _, pts) = self.graph_at(p0c);
                            if pts > cts {
                                return None;
                            }
                            cur = p0c;
                            continue;
                        }
                        let odb = match &odb_lazy {
                            Some(o) => o,
                            None => odb_lazy.insert(GitOdb::open_with_verified_fp(
                                &repo.common_git_dir,
                                Some(self.cg_fp),
                            )?),
                        };
                        let m_tree = odb.read_tree_oid_fast(&self.oid_at(cur))?;
                        let p1_tree = odb.read_tree_oid_fast(&self.oid_at(p1c))?;
                        let same1 = trees_same_on_path_set_memo(
                            odb,
                            &m_tree,
                            &p1_tree,
                            ps,
                            &mut path_memo,
                        )?;
                        let next = if rel1 && same1 {
                            p1c
                        } else if !rel0 && !rel1 && same0 && same1 {
                            terminated = true;
                            break;
                        } else {
                            return None;
                        };
                        let (_, _, pts) = self.graph_at(next);
                        if pts > cts {
                            return None;
                        }
                        cur = next;
                    }
                }
                if !terminated {
                    return None;
                }
                if reverse {
                    p0_oids.reverse();
                }
                let fb_probe = p0_oids
                    .is_empty()
                    .then(|| {
                        self.cheapest_non_matching_from_cids(
                            walk_cids.iter().copied().rev().take(256),
                            plan,
                            false,
                            icase_regex,
                        )
                    })
                    .flatten();
                return Some((p0_oids, p0_words, fb_probe, had_commits));
            }
            return None;
        }

        if saw_ts_tie {
            return None;
        }
        if reverse {
            walk_cids.reverse();
        }
        let mut out = Vec::new();
        let mut cand_words = 0usize;
        for &cid in &walk_cids {
            if no_merges && (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0 {
                continue;
            }
            if self.commit_matches(cid, words, probe.as_ref(), eff_include_merges, icase_regex) {
                let (_, nw, fl) = self.meta_at(cid);
                cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                out.push(self.oid_at(cid));
            }
        }
        if self.has_corrupt_block() {
            return None;
        }
        let fb_probe = out
            .is_empty()
            .then(|| {
                self.cheapest_non_matching_from_cids(
                    walk_cids
                        .iter()
                        .copied()
                        .filter(|&c| !no_merges || (self.meta_at(c).2 & COMMIT_FLAG_MERGE) == 0)
                        .rev()
                        .take(256),
                    plan,
                    eff_include_merges,
                    icase_regex,
                )
            })
            .flatten();
        Some((out, cand_words, fb_probe, had_commits))
    }

    pub fn resolve_rev_cid(&self, repo: &RepoContext, spec: &str) -> Option<usize> {
        let sb = spec.as_bytes();
        let split_pos = sb
            .iter()
            .position(|&b| b == b'~' || b == b'^')
            .unwrap_or(sb.len());
        let base_raw = &spec[..split_pos];
        if base_raw.is_empty() {
            return None;
        }
        let mut suffix = &sb[split_pos..];
        let mut cid = self.resolve_base_ref_cid(repo, base_raw)?;
        while !suffix.is_empty() {
            let op = suffix[0];
            if op != b'~' && op != b'^' {
                return None;
            }
            suffix = &suffix[1..];
            let num_len = suffix.iter().take_while(|b| b.is_ascii_digit()).count();
            let n: usize = if num_len == 0 {
                1
            } else {
                std::str::from_utf8(&suffix[..num_len]).ok()?.parse().ok()?
            };
            suffix = &suffix[num_len..];
            if !suffix.is_empty() && !matches!(suffix[0], b'~' | b'^') {
                return None;
            }
            if op == b'~' {
                for _ in 0..n {
                    let (p0, _, _) = self.graph_at(cid);
                    if (p0 & PARENT_UNINDEXED_BIT) != 0 || p0 == NONE_CID {
                        return None;
                    }
                    cid = p0 as usize;
                    if cid >= self.num_commits {
                        return None;
                    }
                }
            } else {
                match n {
                    0 => {}
                    1 => {
                        let (p0, _, _) = self.graph_at(cid);
                        if (p0 & PARENT_UNINDEXED_BIT) != 0 || p0 == NONE_CID {
                            return None;
                        }
                        cid = p0 as usize;
                    }
                    2 => {
                        let (_, p1, _) = self.graph_at(cid);
                        if (p1 & PARENT_UNINDEXED_BIT) != 0 || p1 == NONE_CID {
                            return None;
                        }
                        cid = p1 as usize;
                    }
                    _ => return None,
                }
                if cid >= self.num_commits {
                    return None;
                }
            }
        }
        Some(cid)
    }

    fn resolve_base_ref_cid(&self, repo: &RepoContext, name: &str) -> Option<usize> {
        if name.is_empty() || name.contains("..") || name.contains('\\') {
            return None;
        }
        let mut hit_oid: Option<Oid20> = None;
        if matches!(name, "HEAD" | "@") && !repo.has_ambiguous_head_ref() {
            hit_oid = repo.head_oid;
        } else {
            if name.len() == 40
                && let Some(oid40) =
                    parse_hex_oid(name.as_bytes()).filter(|o| self.lookup_oid(o).is_some())
            {
                let odb = GitOdb::open_fast(&repo.common_git_dir)?;
                if odb.object_exists_fast(&oid40) {
                    hit_oid = Some(oid40);
                }
            } else if (4..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_hexdigit())
            {
                let odb = GitOdb::open_fast(&repo.common_git_dir)?;
                match odb.lookup_unique_prefix_oid(name.as_bytes()) {
                    Ok(Some(u_oid)) => {
                        hit_oid = Some(odb.peel_any_tag(&u_oid).unwrap_or(u_oid));
                    }
                    Ok(None) => {}
                    Err(()) => return None,
                }
            }
            let mut ambig_err = false;
            for_each_dwim_candidate(name, |cand, r0| {
                match resolve_dwim_candidate(repo, cand, r0) {
                    Ok(Some(oid)) => {
                        if hit_oid.is_some() {
                            ambig_err = true;
                            false
                        } else {
                            hit_oid = Some(oid);
                            true
                        }
                    }
                    Ok(None) => true,
                    Err(()) => {
                        ambig_err = true;
                        false
                    }
                }
            });
            if ambig_err {
                return None;
            }
        }
        let oid = hit_oid.filter(|&o| o != ZERO_OID)?;
        self.lookup_oid(&oid)
    }

    #[inline]
    fn commit_added_follow_path(
        &self,
        cid: usize,
        w_off: usize,
        nw: usize,
        fl: u16,
        words: &[u64],
        add_qgs: &[QueryGram; 4],
    ) -> bool {
        if (fl & COMMIT_FLAG_SATURATED) != 0 {
            return true;
        }
        if nw == 0 || self.graph_at(cid).0 == NONE_CID {
            return false;
        }
        let Some(slice) = w_off.checked_add(nw).and_then(|end| words.get(w_off..end)) else {
            return true;
        };
        let nw64 = nw as u64;
        let mut corrupt = false;
        let added = add_qgs.iter().all(|qg| {
            let idx = ((qg.h32 * nw64) >> 32) as usize;
            if !self.ensure_word_verified(w_off + idx) {
                corrupt = true;
                return true;
            }
            (u64::from_le(slice[idx]) & qg.mask) == qg.mask
        });
        corrupt || added
    }

    pub(super) fn follow_merges_cannot_rename(
        &self,
        repo: &RepoContext,
        merge_cids: &[(usize, u16)],
        exact_path: &[u8],
    ) -> bool {
        if merge_cids.is_empty() {
            return true;
        }
        if merge_cids.len() > 64 {
            return false;
        }
        let Some(ref odb) = GitOdb::open_with_verified_fp(&repo.common_git_dir, Some(self.cg_fp))
        else {
            return false;
        };
        let comps: Vec<&[u8]> = exact_path
            .split(|&b| b == b'/')
            .filter(|s| !s.is_empty())
            .collect();
        if comps.is_empty() {
            return false;
        }
        let mut present_memo: HashMap<Oid20, Option<bool>> = HashMap::new();
        let mut file_present = |tree_oid: &Oid20| -> Option<bool> {
            if let Some(&cached) = present_memo.get(tree_oid) {
                return cached;
            }
            let res = match odb.lookup_tree_path_entry(tree_oid, &comps, false)? {
                Some((mode, _)) => (!crate::odb::is_tree_mode(mode)).then_some(true),
                None => Some(false),
            };
            present_memo.insert(*tree_oid, res);
            res
        };
        for &(cid, fl) in merge_cids {
            if (fl & COMMIT_FLAG_SATURATED) != 0 {
                return false;
            }
            let (p0_raw, p1_raw, _) = self.graph_at(cid);
            if (p0_raw & PARENT_UNINDEXED_BIT) != 0
                || (p1_raw & PARENT_UNINDEXED_BIT) != 0
                || p0_raw == NONE_CID
                || p1_raw == NONE_CID
            {
                return false;
            }
            let (p0_cid, p1_cid) = (p0_raw as usize, p1_raw as usize);
            if p0_cid >= self.num_commits || p1_cid >= self.num_commits {
                return false;
            }
            let Some(m_tree) = odb.read_tree_oid_fast(&self.oid_at(cid)) else {
                return false;
            };
            let Some(p0_tree) = odb.read_tree_oid_fast(&self.oid_at(p0_cid)) else {
                return false;
            };
            let Some(p1_tree) = odb.read_tree_oid_fast(&self.oid_at(p1_cid)) else {
                return false;
            };
            let Some(m_pres) = file_present(&m_tree) else {
                return false;
            };
            if file_present(&p0_tree) != Some(m_pres) || file_present(&p1_tree) != Some(m_pres) {
                return false;
            }
        }
        true
    }

    fn find_treesame_binary_parent(
        &self,
        odb: &GitOdb,
        u: usize,
        p0_cid: usize,
        p1_cid: usize,
        path_set: &PathSet,
        memo: &mut PathEntryMemo,
    ) -> Option<Option<usize>> {
        let m_tree = odb.read_tree_oid_fast(&self.oid_at(u))?;
        let p0_tree = odb.read_tree_oid_fast(&self.oid_at(p0_cid))?;
        if trees_same_on_path_set_memo(odb, &m_tree, &p0_tree, path_set, memo)? {
            return Some(Some(p0_cid));
        }
        let p1_tree = odb.read_tree_oid_fast(&self.oid_at(p1_cid))?;
        if trees_same_on_path_set_memo(odb, &m_tree, &p1_tree, path_set, memo)? {
            return Some(Some(p1_cid));
        }
        Some(None)
    }

    fn find_treesame_octopus_parent(
        odb: &GitOdb,
        m_tree: &Oid20,
        pairs: &[(Oid20, usize)],
        path_set: &PathSet,
        memo: &mut PathEntryMemo,
    ) -> Option<Option<usize>> {
        for &(p_oid, p_cid) in pairs {
            let p_tree = odb.read_tree_oid_fast(&p_oid)?;
            if trees_same_on_path_set_memo(odb, m_tree, &p_tree, path_set, memo)? {
                return Some(Some(p_cid));
            }
        }
        Some(None)
    }

    pub fn filter_cached_path_head_walk(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        spec: &FilterSpec<'_>,
        path_set: &PathSet,
        repo_has_bdat: bool,
    ) -> PathWalkResult {
        let (plan, include_merges, icase_regex) =
            (spec.needle, spec.include_merges, spec.icase_regex);
        let wt_walk_cids: Option<Vec<usize>> = if *head_oid == self.head_oid {
            None
        } else {
            let Some(v) = self.cached_walk_cids(repo, head_oid) else {
                return PathWalkResult::FallbackStage1;
            };
            Some(v)
        };
        let Some(head_cid) = self.lookup_oid(head_oid) else {
            return PathWalkResult::FallbackStage1;
        };
        let probe = compile_probe(plan);
        let words = self.words_slice();
        let monotonic_min_ts = ((self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0)
            .then_some(self.min_commit_ts)
            .flatten();
        let follow_exact_info = if spec.follow {
            let Some(exact) = path_set.exact_repo_paths() else {
                return PathWalkResult::FallbackStage1;
            };
            if exact.len() != 1 || exact[0].1 {
                return PathWalkResult::FallbackStage1;
            }
            let qgs =
                diff_meta_path_grams4(DIFF_META_PATH_ADD, &exact[0].0).map(compile_query_gram);
            Some((exact[0].0.clone(), qgs))
        } else {
            None
        };

        let mut cand_bits = vec![0u64; self.num_commits.div_ceil(64)];
        let mut cand_cids = Vec::new();
        let mut linear_oids = Vec::new();
        let mut cand_words = 0usize;
        let mut any_merge = false;
        let mut path_merge_hits = 0usize;
        let mut follow_merges: Vec<(usize, u16)> = Vec::new();
        let mut probe_tracker = CheapProbeTracker::default();

        let walk_len = wt_walk_cids.as_ref().map_or(self.head_walk_len, Vec::len);
        for pos in 0..walk_len {
            let cid = match &wt_walk_cids {
                Some(v) => v[pos],
                None => match self.walk_cid_at(pos) {
                    Some(c) => c,
                    None => return PathWalkResult::FallbackStage1,
                },
            };
            if let Some(min_ts) = monotonic_min_ts
                && self.graph_at(cid).2 < min_ts
            {
                break;
            }
            let (w_off, nw, fl) = self.meta_at(cid);
            if (fl & COMMIT_FLAG_MERGE) != 0 {
                if spec.follow {
                    if follow_merges.len() >= 64 {
                        return PathWalkResult::FallbackStage1;
                    }
                    follow_merges.push((cid, fl));
                    continue;
                }
                any_merge = true;
                if self.commit_matches_path_set(cid, words, path_set) {
                    path_merge_hits += 1;
                    if include_merges
                        && self.commit_matches(cid, words, probe.as_ref(), true, icase_regex)
                    {
                        cand_bits[cid >> 6] |= 1u64 << (cid & 63);
                        cand_cids.push(cid);
                        cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                    }
                }
                continue;
            }
            let within_ts = self.commit_within_ts_bounds(cid);
            let raw_touches_path = self.commit_matches_path_set(cid, words, path_set);
            if let Some((_, ref add_qgs)) = follow_exact_info
                && raw_touches_path
                && self.commit_added_follow_path(cid, w_off, nw, fl, words, add_qgs)
            {
                return PathWalkResult::FallbackStage1;
            }
            let touches_path = within_ts && raw_touches_path;
            if !self.only_merges
                && touches_path
                && self.commit_matches(cid, words, probe.as_ref(), false, icase_regex)
            {
                cand_bits[cid >> 6] |= 1u64 << (cid & 63);
                cand_cids.push(cid);
                cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                linear_oids.push(self.oid_at(cid));
            } else if cand_cids.is_empty()
                && !self.commit_matches(cid, words, probe.as_ref(), include_merges, icase_regex)
            {
                probe_tracker.observe_cid(self, cid);
            }
        }

        let has_any_probe = probe.is_some()
            || self.meta_probe.is_some()
            || self.only_merges
            || self.min_commit_ts.is_some()
            || self.max_commit_ts.is_some();
        let prefer_bdat_for_density = !spec.follow && (!has_any_probe || cand_cids.len() > 512);
        if repo_has_bdat
            && !cand_cids.is_empty()
            && any_merge
            && path_merge_hits > 0
            && prefer_bdat_for_density
        {
            return PathWalkResult::PreferNativeBdat;
        }
        if self.has_corrupt_block() {
            return PathWalkResult::FallbackStage1;
        }
        if let Some((ref exact_p, _)) = follow_exact_info
            && !self.follow_merges_cannot_rename(repo, &follow_merges, exact_p)
        {
            return PathWalkResult::FallbackStage1;
        }

        let fb_probe = probe_tracker.finish();
        if cand_cids.is_empty() || !any_merge || spec.follow {
            let p = linear_oids.is_empty().then_some(fb_probe).flatten();
            return PathWalkResult::Filtered(linear_oids, cand_words, p);
        }
        if !path_set.exact {
            return PathWalkResult::FallbackStage1;
        }

        if path_merge_hits == 0 {
            let mut p0_oids = Vec::with_capacity(linear_oids.len());
            let mut p0_words = 0usize;
            let mut cur = head_cid;
            let mut steps = 0usize;
            while steps <= self.num_commits {
                steps += 1;
                if (cand_bits[cur >> 6] & (1u64 << (cur & 63))) != 0 {
                    let (_, nw, fl) = self.meta_at(cur);
                    p0_words = p0_words.saturating_add(weighted_cand_words(nw, fl));
                    p0_oids.push(self.oid_at(cur));
                }
                let (p0_raw, _, _) = self.graph_at(cur);
                if (p0_raw & PARENT_UNINDEXED_BIT) != 0 {
                    return PathWalkResult::FallbackStage1;
                }
                let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                if p0 == NONE_CID {
                    let p = p0_oids.is_empty().then_some(fb_probe).flatten();
                    return PathWalkResult::Filtered(p0_oids, p0_words, p);
                }
                let next = p0 as usize;
                if next >= self.num_commits {
                    return PathWalkResult::FallbackStage1;
                }
                cur = next;
            }
            return PathWalkResult::FallbackStage1;
        }

        let mut odb_lazy: Option<GitOdb> = None;
        let mut octopus_parents_cache: HashMap<usize, (Oid20, Vec<(Oid20, usize)>)> =
            HashMap::new();
        let mut path_entry_memo: PathEntryMemo = HashMap::new();
        fn open_odb_lazy<'a>(
            slot: &'a mut Option<GitOdb>,
            common_git_dir: &std::path::Path,
            cg_fp: u32,
        ) -> Option<&'a GitOdb> {
            match slot {
                Some(o) => Some(o),
                None => {
                    Some(slot.insert(GitOdb::open_with_verified_fp(common_git_dir, Some(cg_fp))?))
                }
            }
        }

        if cand_cids.len() <= 512 {
            let mut cand_sorted: Vec<(u64, usize)> =
                cand_cids.iter().map(|&c| (self.graph_at(c).2, c)).collect();
            cand_sorted.sort_unstable_by_key(|a| Reverse(a.0));

            let wpn = cand_sorted.len().div_ceil(64);
            let mut cand_dense = vec![u16::MAX; self.num_commits];
            for (k, &(_, c)) in cand_sorted.iter().enumerate() {
                cand_dense[c] = k as u16;
            }
            let max_cand_ts_in = |slice: &[u64]| -> Option<u64> {
                for (w, &bits) in slice.iter().enumerate() {
                    if bits != 0 {
                        return Some(cand_sorted[w * 64 + bits.trailing_zeros() as usize].0);
                    }
                }
                None
            };

            const MAX_PRUNED_WORDS: usize = (32 * 1024 * 1024) / std::mem::size_of::<u64>();
            let Some(pruned_words) = self
                .num_commits
                .checked_mul(wpn)
                .filter(|&n| n <= MAX_PRUNED_WORDS)
            else {
                return PathWalkResult::FallbackStage1;
            };
            let mut pruned = vec![0u64; pruned_words];
            let mut dfs_state = vec![0u8; self.num_commits];
            let mut stack: Vec<(usize, bool)> = Vec::with_capacity(1024);
            let mut has_cand_inversion = false;
            stack.push((head_cid, false));

            while let Some((u, post)) = stack.pop() {
                if !post {
                    if dfs_state[u] != 0 {
                        continue;
                    }
                    dfs_state[u] = 1;
                    stack.push((u, true));
                    let (p0_raw, p1_raw, _) = self.graph_at(u);
                    if (p0_raw & PARENT_UNINDEXED_BIT) != 0 {
                        return PathWalkResult::FallbackStage1;
                    }
                    let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                    if p0 == NONE_CID {
                        continue;
                    }
                    let p0_cid = p0 as usize;
                    if p0_cid >= self.num_commits {
                        return PathWalkResult::FallbackStage1;
                    }
                    if (p1_raw & PARENT_UNINDEXED_BIT) != 0 {
                        let Some(odb) =
                            open_odb_lazy(&mut odb_lazy, &repo.common_git_dir, self.cg_fp)
                        else {
                            return PathWalkResult::FallbackStage1;
                        };
                        let Some((m_tree, parents)) =
                            odb.read_all_parents_and_tree(&self.oid_at(u))
                        else {
                            return PathWalkResult::FallbackStage1;
                        };
                        let mut pairs = Vec::with_capacity(parents.len());
                        for p_oid in parents {
                            let Some(pc) = self.lookup_oid(&p_oid) else {
                                return PathWalkResult::FallbackStage1;
                            };
                            if dfs_state[pc] == 1 {
                                return PathWalkResult::FallbackStage1;
                            }
                            if dfs_state[pc] == 0 {
                                stack.push((pc, false));
                            }
                            pairs.push((p_oid, pc));
                        }
                        octopus_parents_cache.insert(u, (m_tree, pairs));
                    } else {
                        let p1 = p1_raw & !PARENT_UNINDEXED_BIT;
                        if p1 != NONE_CID {
                            let p1_cid = p1 as usize;
                            if p1_cid >= self.num_commits || dfs_state[p1_cid] == 1 {
                                return PathWalkResult::FallbackStage1;
                            }
                            if dfs_state[p1_cid] == 0 {
                                stack.push((p1_cid, false));
                            }
                        }
                        if dfs_state[p0_cid] == 1 {
                            return PathWalkResult::FallbackStage1;
                        }
                        if dfs_state[p0_cid] == 0 {
                            stack.push((p0_cid, false));
                        }
                    }
                } else {
                    dfs_state[u] = 2;
                    let (p0_raw, p1_raw, u_ts) = self.graph_at(u);
                    let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                    let u_base = u * wpn;
                    if p0 == NONE_CID {
                        let d = cand_dense[u];
                        if d != u16::MAX {
                            pruned[u_base + (d as usize >> 6)] |= 1u64 << (d & 63);
                        }
                        continue;
                    }
                    let p0_cid = p0 as usize;
                    if dfs_state[p0_cid] != 2 {
                        return PathWalkResult::FallbackStage1;
                    }
                    let p1_unidx = (p1_raw & PARENT_UNINDEXED_BIT) != 0;
                    let p1 = p1_raw & !PARENT_UNINDEXED_BIT;

                    if !p1_unidx && p1 == NONE_CID {
                        let p0_base = p0_cid * wpn;
                        pruned.copy_within(p0_base..p0_base + wpn, u_base);
                        if let Some(max_ct) = max_cand_ts_in(&pruned[u_base..u_base + wpn])
                            && u_ts < max_ct
                        {
                            has_cand_inversion = true;
                        }
                        let d = cand_dense[u];
                        if d != u16::MAX {
                            pruned[u_base + (d as usize >> 6)] |= 1u64 << (d & 63);
                        }
                        continue;
                    }

                    if p1_unidx {
                        let Some((m_tree, pairs)) = octopus_parents_cache.get(&u) else {
                            return PathWalkResult::FallbackStage1;
                        };
                        if pairs.iter().any(|&(_, pc)| dfs_state[pc] != 2) {
                            return PathWalkResult::FallbackStage1;
                        }
                        let u_cand = cand_dense[u];
                        let p0_slice_base = pairs[0].1 * wpn;
                        let all_same = u_cand == u16::MAX
                            && pairs[1..].iter().all(|&(_, pc)| {
                                pruned[pc * wpn..pc * wpn + wpn]
                                    == pruned[p0_slice_base..p0_slice_base + wpn]
                            });
                        if all_same || !self.commit_matches_path_set(u, words, path_set) {
                            pruned.copy_within(p0_slice_base..p0_slice_base + wpn, u_base);
                        } else {
                            let Some(odb) =
                                open_odb_lazy(&mut odb_lazy, &repo.common_git_dir, self.cg_fp)
                            else {
                                return PathWalkResult::FallbackStage1;
                            };
                            let Some(simplified) = Self::find_treesame_octopus_parent(
                                odb,
                                m_tree,
                                pairs,
                                path_set,
                                &mut path_entry_memo,
                            ) else {
                                return PathWalkResult::FallbackStage1;
                            };
                            if let Some(only_pc) = simplified {
                                pruned.copy_within(only_pc * wpn..only_pc * wpn + wpn, u_base);
                            } else {
                                for &(_, pc) in pairs {
                                    let pb = pc * wpn;
                                    for w in 0..wpn {
                                        pruned[u_base + w] |= pruned[pb + w];
                                    }
                                }
                                if u_cand != u16::MAX {
                                    if let Some(max_ct) =
                                        max_cand_ts_in(&pruned[u_base..u_base + wpn])
                                        && u_ts < max_ct
                                    {
                                        has_cand_inversion = true;
                                    }
                                    pruned[u_base + (u_cand as usize >> 6)] |=
                                        1u64 << (u_cand & 63);
                                }
                            }
                        }
                    } else {
                        let p1_cid = p1 as usize;
                        if dfs_state[p1_cid] != 2 {
                            return PathWalkResult::FallbackStage1;
                        }
                        let u_cand = cand_dense[u];
                        let (p0_b, p1_b) = (p0_cid * wpn, p1_cid * wpn);
                        if (u_cand == u16::MAX
                            && pruned[p0_b..p0_b + wpn] == pruned[p1_b..p1_b + wpn])
                            || !self.commit_matches_path_set(u, words, path_set)
                        {
                            pruned.copy_within(p0_b..p0_b + wpn, u_base);
                        } else {
                            let Some(odb) =
                                open_odb_lazy(&mut odb_lazy, &repo.common_git_dir, self.cg_fp)
                            else {
                                return PathWalkResult::FallbackStage1;
                            };
                            let Some(simplified) = self.find_treesame_binary_parent(
                                odb,
                                u,
                                p0_cid,
                                p1_cid,
                                path_set,
                                &mut path_entry_memo,
                            ) else {
                                return PathWalkResult::FallbackStage1;
                            };
                            if let Some(only_pc) = simplified {
                                let ob = only_pc * wpn;
                                pruned.copy_within(ob..ob + wpn, u_base);
                            } else {
                                for w in 0..wpn {
                                    pruned[u_base + w] = pruned[p0_b + w] | pruned[p1_b + w];
                                }
                                if u_cand != u16::MAX {
                                    if let Some(max_ct) =
                                        max_cand_ts_in(&pruned[u_base..u_base + wpn])
                                        && u_ts < max_ct
                                    {
                                        has_cand_inversion = true;
                                    }
                                    pruned[u_base + (u_cand as usize >> 6)] |=
                                        1u64 << (u_cand & 63);
                                }
                            }
                        }
                    }

                    if let Some(max_ct) = max_cand_ts_in(&pruned[u_base..u_base + wpn])
                        && u_ts < max_ct
                    {
                        has_cand_inversion = true;
                    }
                }
            }

            let head_base = head_cid * wpn;
            let mut surviving: Vec<(u64, usize)> = Vec::new();
            cand_bits.fill(0);
            for (w, &word) in pruned[head_base..head_base + wpn].iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let (ts, cid) = cand_sorted[w * 64 + b];
                    cand_bits[cid >> 6] |= 1u64 << (cid & 63);
                    surviving.push((ts, cid));
                }
            }
            if surviving.is_empty() {
                return PathWalkResult::Filtered(Vec::new(), 0, fb_probe);
            }
            if surviving.len() <= 1
                || (!has_cand_inversion && !surviving.windows(2).any(|w| w[0].0 == w[1].0))
            {
                let mut out_oids = Vec::with_capacity(surviving.len());
                let mut out_words = 0usize;
                for &(_, cid) in &surviving {
                    let (_, nw, fl) = self.meta_at(cid);
                    out_words = out_words.saturating_add(weighted_cand_words(nw, fl));
                    out_oids.push(self.oid_at(cid));
                }
                return PathWalkResult::Filtered(out_oids, out_words, None);
            }
        } else if repo_has_bdat {
            return PathWalkResult::PreferNativeBdat;
        }

        let mut anc_bits = cand_bits.clone();
        let mut anc_merge_hits = 0usize;
        {
            let mut dfs_state = vec![0u8; self.num_commits];
            let mut stack: Vec<(usize, bool)> = Vec::with_capacity(1024);
            stack.push((head_cid, false));
            while let Some((u, post)) = stack.pop() {
                if !post {
                    if dfs_state[u] != 0 {
                        continue;
                    }
                    dfs_state[u] = 1;
                    stack.push((u, true));
                    let (p0_raw, p1_raw, _) = self.graph_at(u);
                    if (p0_raw & PARENT_UNINDEXED_BIT) != 0 {
                        return PathWalkResult::FallbackStage1;
                    }
                    let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                    if p0 == NONE_CID {
                        continue;
                    }
                    let p0_cid = p0 as usize;
                    if p0_cid >= self.num_commits {
                        return PathWalkResult::FallbackStage1;
                    }
                    if (p1_raw & PARENT_UNINDEXED_BIT) != 0 {
                        if let Entry::Vacant(e) = octopus_parents_cache.entry(u) {
                            let Some(odb) =
                                open_odb_lazy(&mut odb_lazy, &repo.common_git_dir, self.cg_fp)
                            else {
                                return PathWalkResult::FallbackStage1;
                            };
                            let Some((m_tree, parents)) =
                                odb.read_all_parents_and_tree(&self.oid_at(u))
                            else {
                                return PathWalkResult::FallbackStage1;
                            };
                            let mut pairs = Vec::with_capacity(parents.len());
                            for p_oid in parents {
                                let Some(pc) = self.lookup_oid(&p_oid) else {
                                    return PathWalkResult::FallbackStage1;
                                };
                                pairs.push((p_oid, pc));
                            }
                            e.insert((m_tree, pairs));
                        }
                        if let Some((_, pairs)) = octopus_parents_cache.get(&u) {
                            for &(_, pc) in pairs {
                                if dfs_state[pc] == 0 {
                                    stack.push((pc, false));
                                }
                            }
                        }
                    } else {
                        let p1 = p1_raw & !PARENT_UNINDEXED_BIT;
                        if p1 != NONE_CID {
                            let p1_cid = p1 as usize;
                            if p1_cid >= self.num_commits {
                                return PathWalkResult::FallbackStage1;
                            }
                            if dfs_state[p1_cid] == 0 {
                                stack.push((p1_cid, false));
                            }
                        }
                        if dfs_state[p0_cid] == 0 {
                            stack.push((p0_cid, false));
                        }
                    }
                } else {
                    let mut reach = (anc_bits[u >> 6] & (1u64 << (u & 63))) != 0;
                    let (p0_raw, p1_raw, _) = self.graph_at(u);
                    let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                    if p0 != NONE_CID {
                        let p0_cid = p0 as usize;
                        reach |= (anc_bits[p0_cid >> 6] & (1u64 << (p0_cid & 63))) != 0;
                        if (p1_raw & PARENT_UNINDEXED_BIT) != 0 {
                            if let Some((_, pairs)) = octopus_parents_cache.get(&u) {
                                for &(_, pc) in pairs {
                                    reach |= (anc_bits[pc >> 6] & (1u64 << (pc & 63))) != 0;
                                }
                            }
                        } else {
                            let p1 = p1_raw & !PARENT_UNINDEXED_BIT;
                            if p1 != NONE_CID {
                                let p1_cid = p1 as usize;
                                reach |= (anc_bits[p1_cid >> 6] & (1u64 << (p1_cid & 63))) != 0;
                            }
                        }
                    }
                    if reach {
                        anc_bits[u >> 6] |= 1u64 << (u & 63);
                        let (_, _, fl) = self.meta_at(u);
                        if (fl & COMMIT_FLAG_MERGE) != 0
                            && self.commit_matches_path_set(u, words, path_set)
                        {
                            anc_merge_hits += 1;
                        }
                    }
                }
            }
        }

        if (anc_bits[head_cid >> 6] & (1u64 << (head_cid & 63))) == 0 {
            return PathWalkResult::Filtered(Vec::new(), 0, fb_probe);
        }

        if repo_has_bdat && anc_merge_hits >= 256 {
            return PathWalkResult::PreferNativeBdat;
        }

        let pq_res: Option<(Vec<Oid20>, usize)> = (|| {
            let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
            let mut pq: BinaryHeap<(u64, Reverse<u64>, usize)> = BinaryHeap::new();
            let mut seq = 0u64;

            let (_, _, head_ts) = self.graph_at(head_cid);
            seen[head_cid >> 6] |= 1u64 << (head_cid & 63);
            pq.push((head_ts, Reverse(seq), head_cid));

            let mut out_oids = Vec::with_capacity(linear_oids.len());
            let mut out_words = 0usize;

            let mut push_parent = |p_cid: usize,
                                   seen: &mut [u64],
                                   pq: &mut BinaryHeap<(u64, Reverse<u64>, usize)>|
             -> bool {
                if p_cid >= self.num_commits {
                    return false;
                }
                if (anc_bits[p_cid >> 6] & (1u64 << (p_cid & 63))) == 0 {
                    return true;
                }
                let mask = 1u64 << (p_cid & 63);
                if (seen[p_cid >> 6] & mask) == 0 {
                    seen[p_cid >> 6] |= mask;
                    seq += 1;
                    let (_, _, ts) = self.graph_at(p_cid);
                    pq.push((ts, Reverse(seq), p_cid));
                }
                true
            };

            while let Some((_, _, cid)) = pq.pop() {
                let (p0_raw, p1_raw, _) = self.graph_at(cid);
                let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                let p1_unidx = (p1_raw & PARENT_UNINDEXED_BIT) != 0;
                let p1 = p1_raw & !PARENT_UNINDEXED_BIT;

                if p0 == NONE_CID || (!p1_unidx && p1 == NONE_CID) {
                    if (cand_bits[cid >> 6] & (1u64 << (cid & 63))) != 0 {
                        let (_, nw, fl) = self.meta_at(cid);
                        out_words = out_words.saturating_add(weighted_cand_words(nw, fl));
                        out_oids.push(self.oid_at(cid));
                    }
                    if p0 != NONE_CID && !push_parent(p0 as usize, &mut seen, &mut pq) {
                        return None;
                    }
                    continue;
                }
                let p0_cid = p0 as usize;

                if !self.commit_matches_path_set(cid, words, path_set) {
                    if !push_parent(p0_cid, &mut seen, &mut pq) {
                        return None;
                    }
                    continue;
                }

                let odb = open_odb_lazy(&mut odb_lazy, &repo.common_git_dir, self.cg_fp)?;

                if p1_unidx {
                    let (m_tree, pairs) = octopus_parents_cache.get(&cid)?;
                    if let Some(only_cid) = Self::find_treesame_octopus_parent(
                        odb,
                        m_tree,
                        pairs,
                        path_set,
                        &mut path_entry_memo,
                    )? {
                        if !push_parent(only_cid, &mut seen, &mut pq) {
                            return None;
                        }
                    } else {
                        if (cand_bits[cid >> 6] & (1u64 << (cid & 63))) != 0 {
                            let (_, nw, fl) = self.meta_at(cid);
                            out_words = out_words.saturating_add(weighted_cand_words(nw, fl));
                            out_oids.push(self.oid_at(cid));
                        }
                        for &(_, p_cid) in pairs {
                            if !push_parent(p_cid, &mut seen, &mut pq) {
                                return None;
                            }
                        }
                    }
                    continue;
                }

                let p1_cid = p1 as usize;
                if let Some(only_cid) = self.find_treesame_binary_parent(
                    odb,
                    cid,
                    p0_cid,
                    p1_cid,
                    path_set,
                    &mut path_entry_memo,
                )? {
                    if !push_parent(only_cid, &mut seen, &mut pq) {
                        return None;
                    }
                } else {
                    if (cand_bits[cid >> 6] & (1u64 << (cid & 63))) != 0 {
                        let (_, nw, fl) = self.meta_at(cid);
                        out_words = out_words.saturating_add(weighted_cand_words(nw, fl));
                        out_oids.push(self.oid_at(cid));
                    }
                    if !push_parent(p0_cid, &mut seen, &mut pq)
                        || !push_parent(p1_cid, &mut seen, &mut pq)
                    {
                        return None;
                    }
                }
            }

            Some((out_oids, out_words))
        })();

        match pq_res {
            Some((o, w)) => {
                let p = o.is_empty().then_some(fb_probe).flatten();
                PathWalkResult::Filtered(o, w, p)
            }
            None => PathWalkResult::FallbackStage1,
        }
    }

    pub fn filter_walked_oids(
        &self,
        walked: &[Oid20],
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> (Vec<Oid20>, usize) {
        if self.has_corrupt_block() || !self.ensure_core_verified() {
            return (walked.to_vec(), self.bitset_words_len);
        }
        let probe = compile_probe(plan);
        let words = self.words_slice();
        let mut out = Vec::new();
        let mut cand_words = 0usize;
        for &oid in walked {
            match self.lookup_oid(&oid) {
                Some(cid) => {
                    if self.commit_matches(cid, words, probe.as_ref(), include_merges, icase_regex)
                    {
                        let (_, nw, fl) = self.meta_at(cid);
                        cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                        out.push(oid);
                    }
                }
                None => {
                    cand_words = cand_words.saturating_add(64);
                    out.push(oid);
                }
            }
        }
        if self.has_corrupt_block() {
            return (walked.to_vec(), self.bitset_words_len);
        }
        (out, cand_words)
    }

    #[inline]
    fn count_cids_filtered(&self, cids: &[usize], no_merges: bool) -> usize {
        cids.iter()
            .filter(|&&c| {
                let is_m = (self.meta_at(c).2 & COMMIT_FLAG_MERGE) != 0;
                (!no_merges || !is_m)
                    && (!self.only_merges || is_m)
                    && self.commit_within_ts_bounds(c)
            })
            .count()
    }

    fn try_single_symdiff_cids(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<(Vec<usize>, Vec<usize>, bool)> {
        if (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0 {
            return None;
        }
        let mut parsed_no_merges = false;
        let mut sym_pair: Option<(usize, usize)> = None;
        for arg in walk_args {
            let b = arg.as_encoded_bytes();
            if b == b"--no-merges" {
                parsed_no_merges = true;
                continue;
            }
            if b == b"--reverse" {
                continue;
            }
            if b.is_empty()
                || b.starts_with(b"-")
                || b.starts_with(b":")
                || b.starts_with(b"^")
                || b.windows(2)
                    .any(|w| w == b"^!" || w == b"^-" || w == b"@{" || w == b"^{")
            {
                return None;
            }
            if !had_dashdash && repo.work_base.join(arg).symlink_metadata().is_ok() {
                return None;
            }
            let s = std::str::from_utf8(b).ok()?;
            let (lhs, rhs) = s.split_once("...")?;
            if sym_pair.is_some()
                || lhs.ends_with('.')
                || rhs.starts_with('.')
                || rhs.contains("..")
            {
                return None;
            }
            let l_spec = if lhs.is_empty() { "HEAD" } else { lhs };
            let r_spec = if rhs.is_empty() { "HEAD" } else { rhs };
            let l_cid = self.resolve_rev_cid(repo, l_spec)?;
            let r_cid = self.resolve_rev_cid(repo, r_spec)?;
            sym_pair = Some((l_cid, r_cid));
        }
        let (l_cid, r_cid) = sym_pair?;
        let (left_only, right_only, _) = self.symdiff_and_bases_cids(l_cid, r_cid)?;
        Some((
            left_only,
            right_only,
            self.exclude_merges || parsed_no_merges,
        ))
    }

    pub fn count_left_right_graph_walk(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<(usize, usize)> {
        if (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0 {
            return None;
        }
        if walk_args
            .iter()
            .any(|a| a.as_encoded_bytes() == b"--first-parent")
        {
            return None;
        }
        let sym_count = walk_args
            .iter()
            .filter(|a| {
                let b = a.as_encoded_bytes();
                !b.starts_with(b"-") && b.windows(3).any(|w| w == b"...")
            })
            .count();
        if sym_count > 1 {
            return None;
        }
        if sym_count == 1 {
            let (left_only, right_only, no_merges) =
                self.try_single_symdiff_cids(repo, walk_args, had_dashdash)?;
            return Some((
                self.count_cids_filtered(&left_only, no_merges),
                self.count_cids_filtered(&right_only, no_merges),
            ));
        }
        Some((0, self.count_graph_walk(repo, walk_args, had_dashdash)?))
    }

    pub fn count_graph_walk(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<usize> {
        if let Some((left_only, right_only, no_merges)) =
            self.try_single_symdiff_cids(repo, walk_args, had_dashdash)
        {
            return Some(
                self.count_cids_filtered(&left_only, no_merges)
                    + self.count_cids_filtered(&right_only, no_merges),
            );
        }
        let ParsedGraphWalkRevs {
            mut pos_cids,
            neg_cids,
            first_parent,
            no_merges: parsed_no_merges,
            saw_rev_gen,
            ..
        } = self.parse_graph_walk_revs(repo, walk_args, had_dashdash)?;
        if !neg_cids.is_empty() && (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0 {
            return None;
        }
        let no_merges = self.exclude_merges || parsed_no_merges;
        if pos_cids.is_empty() {
            if saw_rev_gen {
                return Some(0);
            }
            if !neg_cids.is_empty() {
                return None;
            }
            pos_cids.push(self.lookup_oid(&repo.head_oid?)?);
        }
        pos_cids.sort_unstable();
        pos_cids.dedup();
        if first_parent && pos_cids.len() != 1 {
            return None;
        }
        if !first_parent
            && pos_cids.len() == 1
            && neg_cids.len() == 1
            && let Some((_, right_only, _)) = self.symdiff_and_bases_cids(neg_cids[0], pos_cids[0])
        {
            return Some(self.count_cids_filtered(&right_only, no_merges));
        }
        let words_n = self.num_commits.div_ceil(64);
        let unint = self.mark_uninteresting_ancestors(&neg_cids)?;
        let mut seen = vec![0u64; words_n];
        let mut stack = Vec::new();
        for &pc in &pos_cids {
            let w = pc >> 6;
            let m = 1u64 << (pc & 63);
            if (unint[w] & m) == 0 && (seen[w] & m) == 0 {
                seen[w] |= m;
                stack.push(pc);
            }
        }
        let mut count = 0usize;
        while let Some(c) = stack.pop() {
            let (_, _, fl) = self.meta_at(c);
            let is_m = (fl & COMMIT_FLAG_MERGE) != 0;
            if (!no_merges || !is_m)
                && (!self.only_merges || is_m)
                && self.commit_within_ts_bounds(c)
            {
                count += 1;
            }
            let (p0, p1, cts) = self.graph_at(c);
            if first_parent {
                if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                    return None;
                }
                if p0 != NONE_CID {
                    let pc = p0 as usize;
                    if pc >= self.num_commits {
                        return None;
                    }
                    let (_, _, pts) = self.graph_at(pc);
                    if !neg_cids.is_empty() && pts > cts {
                        return None;
                    }
                    let w = pc >> 6;
                    let m = 1u64 << (pc & 63);
                    if (unint[w] & m) == 0 && (seen[w] & m) == 0 {
                        seen[w] |= m;
                        stack.push(pc);
                    }
                }
            } else {
                if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                    return None;
                }
                for p in [p0, p1] {
                    if p != NONE_CID {
                        let pc = p as usize;
                        if pc >= self.num_commits {
                            return None;
                        }
                        let (_, _, pts) = self.graph_at(pc);
                        if !neg_cids.is_empty() && pts > cts {
                            return None;
                        }
                        let w = pc >> 6;
                        let m = 1u64 << (pc & 63);
                        if (unint[w] & m) == 0 && (seen[w] & m) == 0 {
                            seen[w] |= m;
                            stack.push(pc);
                        }
                    }
                }
            }
        }
        Some(count)
    }
}
