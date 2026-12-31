//! `TREESAME` merge simplification, `--follow` rename-safety proofs, and pathspec-pruned
//! `HEAD` / revision-range DAG walks over `ZGITIDX1`.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, hash_map::Entry},
};

use crate::{
    log_engine::FilterSpec,
    needle::{DIFF_META_PATH_ADD, diff_meta_path_grams4},
    odb::{GitOdb, Oid20, is_tree_mode},
};

use super::{
    COMMIT_FLAG_MERGE, COMMIT_FLAG_SATURATED, MappedIndex, NONE_CID, PARENT_UNINDEXED_BIT,
    REPO_FLAG_CLOCK_SKEW, RepoContext, bit_set, bit_test,
    probe::{CheapProbeTracker, PathSet, QueryGram, compile_probe, compile_query_gram},
    reach::trees_same_on_path_set_memo,
    walk::{GraphPathWalkArgs, PathWalkResult},
    weighted_cand_words,
};

type PathEntryMemo = HashMap<(Oid20, usize), Option<(u32, Oid20)>>;
type OctopusCache = HashMap<usize, (Oid20, Vec<usize>)>;

#[inline]
fn open_odb_lazy<'a>(
    slot: &'a mut Option<GitOdb>,
    repo: &RepoContext,
    cg_fp: u32,
) -> Option<&'a GitOdb> {
    match slot {
        Some(o) => Some(o),
        None => {
            Some(slot.insert(GitOdb::open_with_verified_fp(&repo.common_git_dir, Some(cg_fp))?))
        }
    }
}

impl MappedIndex {
    #[inline]
    fn push_cand_oid(&self, cid: usize, words_acc: &mut usize, oids: &mut Vec<Oid20>) {
        let (_, nw, fl) = self.meta_at(cid);
        *words_acc = words_acc.saturating_add(weighted_cand_words(nw, fl));
        oids.push(self.oid_at(cid));
    }

    #[inline]
    pub(super) fn commit_added_follow_path(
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
        let comps: Vec<&[u8]> =
            exact_path.split(|&b| b == b'/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return false;
        }
        let mut present_memo: HashMap<Oid20, Option<bool>> = HashMap::new();
        let mut file_present = |tree_oid: &Oid20| -> Option<bool> {
            if let Some(&cached) = present_memo.get(tree_oid) {
                return cached;
            }
            let res = match odb.lookup_tree_path_entry(tree_oid, &comps, false)? {
                Some((mode, _)) => (!is_tree_mode(mode)).then_some(true),
                None => Some(false),
            };
            present_memo.insert(*tree_oid, res);
            res
        };
        merge_cids.iter().all(|&(cid, fl)| {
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
            let (Some(p0_cid), Some(p1_cid)) = (self.checked_cid(p0_raw), self.checked_cid(p1_raw))
            else {
                return false;
            };
            let tree_of = |c| odb.read_tree_oid_fast(&self.oid_at(c));
            let (Some(mt), Some(t0), Some(t1)) = (tree_of(cid), tree_of(p0_cid), tree_of(p1_cid))
            else {
                return false;
            };
            file_present(&mt)
                .is_some_and(|mp| file_present(&t0) == Some(mp) && file_present(&t1) == Some(mp))
        })
    }

    fn find_treesame_parent(
        &self,
        odb: &GitOdb,
        m_tree: &Oid20,
        parent_cids: &[usize],
        path_set: &PathSet,
        memo: &mut PathEntryMemo,
    ) -> Option<Option<usize>> {
        for &pc in parent_cids {
            let p_tree = odb.read_tree_oid_fast(&self.oid_at(pc))?;
            if trees_same_on_path_set_memo(odb, m_tree, &p_tree, path_set, memo)? {
                return Some(Some(pc));
            }
        }
        Some(None)
    }

    fn ensure_octopus_parents<'a>(
        &self,
        u: usize,
        repo: &RepoContext,
        odb_lazy: &mut Option<GitOdb>,
        cache: &'a mut OctopusCache,
    ) -> Option<&'a (Oid20, Vec<usize>)> {
        if let Entry::Vacant(e) = cache.entry(u) {
            let odb = open_odb_lazy(odb_lazy, repo, self.cg_fp)?;
            let (m_tree, parents) = odb.read_all_parents_and_tree(&self.oid_at(u))?;
            let cids: Option<Vec<usize>> = parents.iter().map(|po| self.lookup_oid(po)).collect();
            e.insert((m_tree, cids?));
        }
        cache.get(&u)
    }

    #[inline]
    fn merge_parents<'a>(
        u: usize,
        p0_cid: usize,
        p1_raw: u32,
        bin_buf: &'a mut [usize; 2],
        oct_cache: &'a OctopusCache,
    ) -> Option<(Option<Oid20>, &'a [usize])> {
        if (p1_raw & PARENT_UNINDEXED_BIT) != 0 {
            let (m_tree, cids) = oct_cache.get(&u)?;
            Some((Some(*m_tree), cids.as_slice()))
        } else {
            *bin_buf = [p0_cid, (p1_raw & !PARENT_UNINDEXED_BIT) as usize];
            Some((None, &bin_buf[..]))
        }
    }

    /// Pushes unvisited parents of `u` onto `stack` for iterative post-order DAG DFS, returning
    /// `false` on unindexed `p0`, out-of-range CIDs, octopus ODB load failure, or corrupt cycles.
    fn push_dag_dfs_parents(
        &self,
        u: usize,
        repo: &RepoContext,
        odb_lazy: &mut Option<GitOdb>,
        oct_cache: &mut OctopusCache,
        dfs_state: &[u8],
        stack: &mut Vec<(usize, bool)>,
    ) -> bool {
        let (p0_raw, p1_raw, _) = self.graph_at(u);
        if (p0_raw & PARENT_UNINDEXED_BIT) != 0 {
            return false;
        }
        if p0_raw == NONE_CID {
            return true;
        }
        let Some(p0_cid) = self.checked_cid(p0_raw) else { return false };
        if (p1_raw & PARENT_UNINDEXED_BIT) != 0 {
            let Some((_, cids)) = self.ensure_octopus_parents(u, repo, odb_lazy, oct_cache) else {
                return false;
            };
            for &pc in cids {
                if dfs_state[pc] == 1 {
                    return false;
                }
                if dfs_state[pc] == 0 {
                    stack.push((pc, false));
                }
            }
            return true;
        }
        if p1_raw != NONE_CID {
            let Some(p1_cid) = self.checked_cid(p1_raw).filter(|&c| dfs_state[c] != 1) else {
                return false;
            };
            if dfs_state[p1_cid] == 0 {
                stack.push((p1_cid, false));
            }
        }
        if dfs_state[p0_cid] == 1 {
            return false;
        }
        if dfs_state[p0_cid] == 0 {
            stack.push((p0_cid, false));
        }
        true
    }

    pub(super) fn filter_graph_walk_with_path(
        &self,
        args: GraphPathWalkArgs<'_>,
    ) -> Option<(Vec<Oid20>, usize, Option<Oid20>, bool)> {
        let GraphPathWalkArgs {
            repo,
            ps,
            plan,
            probe,
            mut walk_cids,
            pos_cids,
            neg_cids,
            unint,
            first_parent,
            reverse,
            no_merges,
            eff_include_merges,
            icase_regex,
            follow,
            full_history,
            saw_ts_tie,
            had_commits,
        } = args;
        let words = self.words_slice();
        if first_parent {
            if !neg_cids.is_empty() {
                for &cid in &walk_cids {
                    if (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0 {
                        let p0 = self.graph_at(cid).0;
                        if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                            return None;
                        }
                        if p0 != NONE_CID {
                            let p0c = self.checked_cid(p0)?;
                            if bit_test(unint, p0c) && !neg_cids.contains(&p0c) {
                                return None;
                            }
                        }
                    }
                }
            }
            if reverse {
                walk_cids.reverse();
            }
            let (mut out, mut cand_words) = (Vec::new(), 0usize);
            for &cid in &walk_cids {
                if (!no_merges || (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) == 0)
                    && self.commit_matches_path_set(cid, words, ps)
                    && self.commit_matches(cid, words, probe, eff_include_merges, icase_regex)
                {
                    self.push_cand_oid(cid, &mut cand_words, &mut out);
                }
            }
            if self.has_corrupt_block() {
                return None;
            }
            let fb_probe = out
                .is_empty()
                .then(|| {
                    self.fallback_probe_for_walk(
                        &walk_cids,
                        no_merges,
                        plan,
                        eff_include_merges,
                        icase_regex,
                    )
                })
                .flatten();
            return Some((out, cand_words, fb_probe, had_commits));
        }

        let (mut any_merge, mut merge_path_hits, mut cand_cids) = (false, 0usize, Vec::new());
        for &cid in &walk_cids {
            if (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0 {
                any_merge = true;
                merge_path_hits += usize::from(self.commit_matches_path_set(cid, words, ps));
            } else if self.commit_matches_path_set(cid, words, ps)
                && self.commit_matches(cid, words, probe, false, icase_regex)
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
            let fb_probe =
                self.fallback_probe_for_walk(&walk_cids, no_merges, plan, false, icase_regex);
            return (!self.has_corrupt_block()).then_some((Vec::new(), 0, fb_probe, had_commits));
        }
        if !any_merge || full_history_linear_only {
            if cand_cids.len() > 1 && saw_ts_tie {
                return None;
            }
            if reverse {
                cand_cids.reverse();
            }
            let (mut out, mut cand_words) = (Vec::with_capacity(cand_cids.len()), 0usize);
            for cid in cand_cids {
                self.push_cand_oid(cid, &mut cand_words, &mut out);
            }
            return (!self.has_corrupt_block()).then_some((out, cand_words, None, had_commits));
        }
        if !can_treesame_walk {
            return None;
        }

        let mut cand_bits = vec![0u64; self.num_commits.div_ceil(64)];
        for &c in &cand_cids {
            bit_set(&mut cand_bits, c);
        }
        let (mut odb_lazy, mut path_memo) = (None, PathEntryMemo::new());
        let (mut p0_oids, mut p0_words) = (Vec::with_capacity(cand_cids.len()), 0usize);
        let (mut cur, mut terminated) = (pos_cids[0], false);
        for _ in 0..=self.num_commits {
            if !unint.is_empty() && bit_test(unint, cur) {
                terminated = true;
                break;
            }
            let (p0, p1_raw, cts) = self.graph_at(cur);
            if (self.meta_at(cur).2 & COMMIT_FLAG_MERGE) == 0 {
                if bit_test(&cand_bits, cur) {
                    self.push_cand_oid(cur, &mut p0_words, &mut p0_oids);
                }
                if (p0 & PARENT_UNINDEXED_BIT) != 0 {
                    return None;
                }
                if p0 == NONE_CID {
                    terminated = true;
                    break;
                }
                let pc = self.checked_cid(p0)?;
                if self.graph_at(pc).2 > cts {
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
                let (p0c, p1c) = (self.checked_cid(p0)?, self.checked_cid(p1_raw)?);
                // Match Git's `relevant_commit(p)` (`(flags & (UNINTERESTING | BOTTOM)) != UNINTERESTING`):
                // a direct negative range bottom (`neg_cids`) counts as relevant.
                let is_rel = |c| unint.is_empty() || !bit_test(unint, c) || neg_cids.contains(&c);
                let (rel0, rel1) = (is_rel(p0c), is_rel(p1c));
                let mut m_tree_opt: Option<Oid20> = None;
                let same0 = if !self.commit_matches_path_set(cur, words, ps) {
                    true
                } else {
                    let odb = open_odb_lazy(&mut odb_lazy, repo, self.cg_fp)?;
                    let m_tree = *m_tree_opt.insert(odb.read_tree_oid_fast(&self.oid_at(cur))?);
                    let p0_tree = odb.read_tree_oid_fast(&self.oid_at(p0c))?;
                    trees_same_on_path_set_memo(odb, &m_tree, &p0_tree, ps, &mut path_memo)?
                };
                if rel0 && same0 {
                    if self.graph_at(p0c).2 > cts {
                        return None;
                    }
                    cur = p0c;
                    continue;
                }
                let odb = open_odb_lazy(&mut odb_lazy, repo, self.cg_fp)?;
                let m_tree = match m_tree_opt {
                    Some(t) => t,
                    None => odb.read_tree_oid_fast(&self.oid_at(cur))?,
                };
                let p1_tree = odb.read_tree_oid_fast(&self.oid_at(p1c))?;
                let same1 =
                    trees_same_on_path_set_memo(odb, &m_tree, &p1_tree, ps, &mut path_memo)?;
                let next = if rel1 && same1 {
                    if same0 {
                        return None;
                    }
                    p1c
                } else if !rel0 && !rel1 && same0 && same1 {
                    terminated = true;
                    break;
                } else {
                    return None;
                };
                if self.graph_at(next).2 > cts {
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
            .then(|| self.fallback_probe_for_walk(&walk_cids, false, plan, false, icase_regex))
            .flatten();
        (!self.has_corrupt_block()).then_some((p0_oids, p0_words, fb_probe, had_commits))
    }

    pub fn filter_cached_path_head_walk(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        spec: &FilterSpec<'_>,
        path_set: &PathSet,
        repo_has_bdat: bool,
    ) -> PathWalkResult {
        if !repo.object_exists_in_odb(head_oid) {
            return PathWalkResult::FallbackStage1;
        }
        let (plan, include_merges, icase_regex) =
            (spec.needle, spec.include_merges, spec.icase_regex);
        let wt_walk_cids = if *head_oid == self.head_oid {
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
        let (probe, words) = (compile_probe(plan), self.words_slice());
        let monotonic_min_ts =
            ((self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0).then_some(self.min_commit_ts).flatten();
        let follow_exact_info = if spec.follow {
            let Some(exact) = path_set.exact_repo_paths().filter(|e| e.len() == 1 && !e[0].1)
            else {
                return PathWalkResult::FallbackStage1;
            };
            let qgs =
                diff_meta_path_grams4(DIFF_META_PATH_ADD, &exact[0].0).map(compile_query_gram);
            Some((exact[0].0.clone(), qgs))
        } else {
            None
        };

        let mut cand_bits = vec![0u64; self.num_commits.div_ceil(64)];
        let (mut cand_cids, mut linear_oids) = (Vec::new(), Vec::new());
        let (mut cand_words, mut any_merge, mut path_merge_hits) = (0usize, false, 0usize);
        let (mut follow_merges, mut probe_tracker) =
            (Vec::<(usize, u16)>::new(), CheapProbeTracker::default());

        let walk_len = wt_walk_cids.as_ref().map_or(self.head_walk_len, Vec::len);
        for pos in 0..walk_len {
            let Some(cid) = (match &wt_walk_cids {
                Some(v) => Some(v[pos]),
                None => self.walk_cid_at(pos),
            }) else {
                return PathWalkResult::FallbackStage1;
            };
            if monotonic_min_ts.is_some_and(|min_ts| self.graph_at(cid).2 < min_ts) {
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
                        bit_set(&mut cand_bits, cid);
                        cand_cids.push(cid);
                        cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                    }
                }
                continue;
            }
            let raw_touches_path = self.commit_matches_path_set(cid, words, path_set);
            if let Some((_, ref add_qgs)) = follow_exact_info
                && raw_touches_path
                && self.commit_added_follow_path(cid, w_off, nw, fl, words, add_qgs)
            {
                return PathWalkResult::FallbackStage1;
            }
            if !self.only_merges
                && self.commit_within_ts_bounds(cid)
                && raw_touches_path
                && self.commit_matches(cid, words, probe.as_ref(), false, icase_regex)
            {
                bit_set(&mut cand_bits, cid);
                cand_cids.push(cid);
                self.push_cand_oid(cid, &mut cand_words, &mut linear_oids);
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
        if repo_has_bdat
            && !cand_cids.is_empty()
            && any_merge
            && path_merge_hits > 0
            && !spec.follow
            && (!has_any_probe || cand_cids.len() > 512)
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
            if self.has_corrupt_block() {
                return PathWalkResult::FallbackStage1;
            }
            let p = linear_oids.is_empty().then_some(fb_probe).flatten();
            return PathWalkResult::Filtered(linear_oids, cand_words, p);
        }
        if !path_set.exact {
            return PathWalkResult::FallbackStage1;
        }

        if path_merge_hits == 0 {
            let (mut p0_oids, mut p0_words, mut cur) =
                (Vec::with_capacity(linear_oids.len()), 0usize, head_cid);
            for _ in 0..=self.num_commits {
                if bit_test(&cand_bits, cur) {
                    self.push_cand_oid(cur, &mut p0_words, &mut p0_oids);
                }
                let p0_raw = self.graph_at(cur).0;
                if (p0_raw & PARENT_UNINDEXED_BIT) != 0 {
                    return PathWalkResult::FallbackStage1;
                }
                if p0_raw == NONE_CID {
                    if self.has_corrupt_block() {
                        return PathWalkResult::FallbackStage1;
                    }
                    let p = p0_oids.is_empty().then_some(fb_probe).flatten();
                    return PathWalkResult::Filtered(p0_oids, p0_words, p);
                }
                let Some(next) = self.checked_cid(p0_raw) else {
                    return PathWalkResult::FallbackStage1;
                };
                cur = next;
            }
            return PathWalkResult::FallbackStage1;
        }

        let (mut odb_lazy, mut oct_cache, mut path_memo) =
            (None, OctopusCache::new(), PathEntryMemo::new());
        let mut bin_buf = [0usize; 2];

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
                slice.iter().enumerate().find_map(|(w, &bits)| {
                    (bits != 0).then(|| cand_sorted[w * 64 + bits.trailing_zeros() as usize].0)
                })
            };

            const MAX_PRUNED_WORDS: usize = (32 * 1024 * 1024) / std::mem::size_of::<u64>();
            let Some(pruned_words) =
                self.num_commits.checked_mul(wpn).filter(|&n| n <= MAX_PRUNED_WORDS)
            else {
                return PathWalkResult::FallbackStage1;
            };
            let (mut pruned, mut dfs_state) =
                (vec![0u64; pruned_words], vec![0u8; self.num_commits]);
            let (mut stack, mut has_cand_inversion) = (Vec::with_capacity(1024), false);
            stack.push((head_cid, false));

            while let Some((u, post)) = stack.pop() {
                if !post {
                    if dfs_state[u] != 0 {
                        continue;
                    }
                    dfs_state[u] = 1;
                    stack.push((u, true));
                    if !self.push_dag_dfs_parents(
                        u,
                        repo,
                        &mut odb_lazy,
                        &mut oct_cache,
                        &dfs_state,
                        &mut stack,
                    ) {
                        return PathWalkResult::FallbackStage1;
                    }
                } else {
                    dfs_state[u] = 2;
                    let (p0_raw, p1_raw, u_ts) = self.graph_at(u);
                    let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                    let (u_base, d) = (u * wpn, cand_dense[u]);
                    if p0 == NONE_CID {
                        if d != u16::MAX {
                            bit_set(&mut pruned[u_base..u_base + wpn], d as usize);
                        }
                        continue;
                    }
                    let p0_cid = p0 as usize;
                    if dfs_state[p0_cid] != 2 {
                        return PathWalkResult::FallbackStage1;
                    }
                    if p1_raw == NONE_CID {
                        pruned.copy_within(p0_cid * wpn..p0_cid * wpn + wpn, u_base);
                        has_cand_inversion |=
                            max_cand_ts_in(&pruned[u_base..u_base + wpn]).is_some_and(|t| u_ts < t);
                        if d != u16::MAX {
                            bit_set(&mut pruned[u_base..u_base + wpn], d as usize);
                        }
                        continue;
                    }

                    let Some((cached_mt, parents)) =
                        Self::merge_parents(u, p0_cid, p1_raw, &mut bin_buf, &oct_cache)
                    else {
                        return PathWalkResult::FallbackStage1;
                    };
                    if parents.iter().any(|&pc| dfs_state[pc] != 2) {
                        return PathWalkResult::FallbackStage1;
                    }
                    let p0_b = parents[0] * wpn;
                    let all_same = d == u16::MAX
                        && parents[1..].iter().all(|&pc| {
                            pruned[pc * wpn..pc * wpn + wpn] == pruned[p0_b..p0_b + wpn]
                        });
                    let simplified = if all_same
                        || !self.commit_matches_path_set(u, words, path_set)
                    {
                        Some(parents[0])
                    } else {
                        let Some(odb) = open_odb_lazy(&mut odb_lazy, repo, self.cg_fp) else {
                            return PathWalkResult::FallbackStage1;
                        };
                        let Some(mt) =
                            cached_mt.or_else(|| odb.read_tree_oid_fast(&self.oid_at(u)))
                        else {
                            return PathWalkResult::FallbackStage1;
                        };
                        let Some(s) =
                            self.find_treesame_parent(odb, &mt, parents, path_set, &mut path_memo)
                        else {
                            return PathWalkResult::FallbackStage1;
                        };
                        if s.is_none() {
                            for &pc in parents {
                                for w in 0..wpn {
                                    pruned[u_base + w] |= pruned[pc * wpn + w];
                                }
                            }
                        }
                        s
                    };
                    if let Some(only_pc) = simplified {
                        pruned.copy_within(only_pc * wpn..only_pc * wpn + wpn, u_base);
                    } else if d != u16::MAX {
                        has_cand_inversion |=
                            max_cand_ts_in(&pruned[u_base..u_base + wpn]).is_some_and(|t| u_ts < t);
                        bit_set(&mut pruned[u_base..u_base + wpn], d as usize);
                    }
                    has_cand_inversion |=
                        max_cand_ts_in(&pruned[u_base..u_base + wpn]).is_some_and(|t| u_ts < t);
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
                    bit_set(&mut cand_bits, cid);
                    surviving.push((ts, cid));
                }
            }
            if surviving.is_empty() {
                return if self.has_corrupt_block() {
                    PathWalkResult::FallbackStage1
                } else {
                    PathWalkResult::Filtered(Vec::new(), 0, fb_probe)
                };
            }
            if surviving.len() <= 1
                || (!has_cand_inversion && !surviving.windows(2).any(|w| w[0].0 == w[1].0))
            {
                let (mut out_oids, mut out_words) = (Vec::with_capacity(surviving.len()), 0usize);
                for &(_, cid) in &surviving {
                    self.push_cand_oid(cid, &mut out_words, &mut out_oids);
                }
                return if self.has_corrupt_block() {
                    PathWalkResult::FallbackStage1
                } else {
                    PathWalkResult::Filtered(out_oids, out_words, None)
                };
            }
        } else if repo_has_bdat {
            return PathWalkResult::PreferNativeBdat;
        }

        let (mut anc_bits, mut anc_merge_hits) = (cand_bits.clone(), 0usize);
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
                    if !self.push_dag_dfs_parents(
                        u,
                        repo,
                        &mut odb_lazy,
                        &mut oct_cache,
                        &dfs_state,
                        &mut stack,
                    ) {
                        return PathWalkResult::FallbackStage1;
                    }
                } else {
                    dfs_state[u] = 2;
                    let mut reach = bit_test(&anc_bits, u);
                    let (p0_raw, p1_raw, _) = self.graph_at(u);
                    let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                    if p0 != NONE_CID {
                        reach |= bit_test(&anc_bits, p0 as usize);
                        if (p1_raw & PARENT_UNINDEXED_BIT) != 0 {
                            if let Some((_, cids)) = oct_cache.get(&u) {
                                reach |= cids.iter().any(|&pc| bit_test(&anc_bits, pc));
                            }
                        } else if p1_raw != NONE_CID {
                            reach |= bit_test(&anc_bits, p1_raw as usize);
                        }
                    }
                    if reach {
                        bit_set(&mut anc_bits, u);
                        if (self.meta_at(u).2 & COMMIT_FLAG_MERGE) != 0
                            && self.commit_matches_path_set(u, words, path_set)
                        {
                            anc_merge_hits += 1;
                        }
                    }
                }
            }
        }

        if !bit_test(&anc_bits, head_cid) {
            return PathWalkResult::Filtered(Vec::new(), 0, fb_probe);
        }
        if repo_has_bdat && anc_merge_hits >= 256 {
            return PathWalkResult::PreferNativeBdat;
        }

        let pq_res: Option<(Vec<Oid20>, usize)> = (|| {
            let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
            let mut pq = BinaryHeap::from([(self.graph_at(head_cid).2, Reverse(0u64), head_cid)]);
            bit_set(&mut seen, head_cid);
            let (mut seq, mut out_oids, mut out_words) =
                (0u64, Vec::with_capacity(linear_oids.len()), 0usize);
            let mut push_parent = |p_cid: usize,
                                   seen: &mut [u64],
                                   pq: &mut BinaryHeap<(u64, Reverse<u64>, usize)>|
             -> bool {
                if p_cid >= self.num_commits {
                    return false;
                }
                if bit_test(&anc_bits, p_cid) && bit_set(seen, p_cid) {
                    seq += 1;
                    pq.push((self.graph_at(p_cid).2, Reverse(seq), p_cid));
                }
                true
            };

            while let Some((_, _, cid)) = pq.pop() {
                let (p0_raw, p1_raw, _) = self.graph_at(cid);
                let p0 = p0_raw & !PARENT_UNINDEXED_BIT;
                if p0 == NONE_CID || p1_raw == NONE_CID {
                    if bit_test(&cand_bits, cid) {
                        self.push_cand_oid(cid, &mut out_words, &mut out_oids);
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
                let (cached_mt, parents) =
                    Self::merge_parents(cid, p0_cid, p1_raw, &mut bin_buf, &oct_cache)?;
                let odb = open_odb_lazy(&mut odb_lazy, repo, self.cg_fp)?;
                let mt = match cached_mt {
                    Some(t) => t,
                    None => odb.read_tree_oid_fast(&self.oid_at(cid))?,
                };
                if let Some(only_cid) =
                    self.find_treesame_parent(odb, &mt, parents, path_set, &mut path_memo)?
                {
                    if !push_parent(only_cid, &mut seen, &mut pq) {
                        return None;
                    }
                } else {
                    if bit_test(&cand_bits, cid) {
                        self.push_cand_oid(cid, &mut out_words, &mut out_oids);
                    }
                    if !parents.iter().all(|&pc| push_parent(pc, &mut seen, &mut pq)) {
                        return None;
                    }
                }
            }
            Some((out_oids, out_words))
        })();

        match pq_res {
            Some((o, w)) if !self.has_corrupt_block() => {
                let p = o.is_empty().then_some(fb_probe).flatten();
                PathWalkResult::Filtered(o, w, p)
            }
            _ => PathWalkResult::FallbackStage1,
        }
    }
}
