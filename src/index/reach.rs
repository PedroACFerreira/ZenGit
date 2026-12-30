//! Zero-spawn DAG reachability (`is_ancestor`, `merge_bases`, `--merged`, `--contains`),
//! untouched `p0`-chain jumping (`blame`, `last-modified`), symmetric-difference pickaxe
//! pruning (`git diff -S/-G`), and memoized historical snapshot pruning (`git grep <rev>`).

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
};

use crate::{
    needle::{DIFF_META_PATH_ADD, NeedlePlan, diff_meta_path_grams4},
    odb::{FileChange, GitOdb, Oid20, TreeDiffOutcome, is_tree_mode},
};

use super::{
    COMMIT_FLAG_COPY_HEAVY, COMMIT_FLAG_ICASE_FOLD, COMMIT_FLAG_MERGE, COMMIT_FLAG_RENAME_HEAVY,
    COMMIT_FLAG_SATURATED, MappedIndex, NONE_CID, PARENT_UNINDEXED_BIT, REPO_FLAG_CLOCK_SKEW,
    RepoContext, bit_set, bit_test,
    probe::{PathSet, compile_probe, compile_query_gram},
};

#[inline]
fn push_word_cids(mut word: u64, wi: usize, out: &mut Vec<usize>) {
    while word != 0 {
        let b = word.trailing_zeros() as usize;
        word &= word - 1;
        out.push((wi << 6) | b);
    }
}

impl MappedIndex {
    pub(super) fn any_cid_may_follow_rename(
        &self,
        repo: &RepoContext,
        cids: &[usize],
        path_set: &PathSet,
        first_parent_merges: bool,
    ) -> bool {
        let Some(exact) = path_set.exact_repo_paths() else { return true };
        if exact.len() != 1 || exact[0].1 {
            return true;
        }
        let add_qgs =
            diff_meta_path_grams4(DIFF_META_PATH_ADD, &exact[0].0).map(compile_query_gram);
        let words = self.words_slice();
        let mut merge_cids: Vec<(usize, u16)> = Vec::new();
        for &cid in cids {
            let (w_off, n_words, fl) = self.meta_at(cid);
            if (fl & COMMIT_FLAG_MERGE) != 0 {
                if first_parent_merges {
                    if self.commit_matches_path_set(cid, words, path_set) {
                        return true;
                    }
                } else if merge_cids.len() >= 64 {
                    return true;
                } else {
                    merge_cids.push((cid, fl));
                }
                continue;
            }
            if self.commit_matches_path_set(cid, words, path_set)
                && self.commit_added_follow_path(cid, w_off, n_words, fl, words, &add_qgs)
            {
                return true;
            }
        }
        self.has_corrupt_block()
            || !self.follow_merges_cannot_rename(repo, &merge_cids, &exact[0].0)
    }

    pub fn jump_untouched_p0_chain(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
    ) -> Option<usize> {
        self.jump_untouched_p0_chain_inner(start_cid, stop_at_cid, path_set, false, false)
            .map(|(c, _)| c)
    }

    /// Same walk, but never steps past a merge commit. `log` output must interleave the side
    /// branch's commits in order, so the first-parent shortcut is only exact on linear history.
    /// The returned commit may itself be that merge.
    pub fn jump_untouched_p0_chain_no_merges(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
    ) -> Option<(usize, bool)> {
        self.jump_untouched_p0_chain_inner(start_cid, stop_at_cid, path_set, false, true)
    }

    pub fn jump_untouched_p0_chain_before_stop(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
    ) -> Option<usize> {
        self.jump_untouched_p0_chain_inner(start_cid, stop_at_cid, path_set, true, false)
            .map(|(c, _)| c)
    }

    fn jump_untouched_p0_chain_inner(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
        stop_before: bool,
        stop_at_merge: bool,
    ) -> Option<(usize, bool)> {
        if start_cid >= self.num_commits {
            return None;
        }
        let stop_anc = match stop_at_cid {
            Some(sc) => Some(self.collect_ancestors_bitset(sc)?),
            None => None,
        };
        let in_stop_anc = |cid: usize| stop_anc.as_deref().is_some_and(|anc| bit_test(anc, cid));
        if in_stop_anc(start_cid) {
            return (!self.has_corrupt_block()).then_some((start_cid, true));
        }
        let words = self.words_slice();
        let (mut cur, mut hit_stop, mut steps) = (start_cid, false, 0usize);
        while steps <= self.num_commits {
            steps += 1;
            let (_, _, fl) = self.meta_at(cur);
            let (p0, _, _) = self.graph_at(cur);
            if (fl & COMMIT_FLAG_SATURATED) != 0
                || ((stop_at_merge || stop_anc.is_some()) && (fl & COMMIT_FLAG_MERGE) != 0)
                || (p0 & PARENT_UNINDEXED_BIT) != 0
                || p0 == NONE_CID
                || self.commit_matches_path_set(cur, words, path_set)
            {
                break;
            }
            let next = p0 as usize;
            if next >= self.num_commits {
                break;
            }
            if in_stop_anc(next) {
                hit_stop = true;
                if !stop_before {
                    cur = next;
                }
                break;
            }
            cur = next;
        }
        (steps <= self.num_commits && !self.has_corrupt_block()).then_some((cur, hit_stop))
    }

    pub fn is_ancestor(&self, anc_cid: usize, desc_cid: usize) -> Option<bool> {
        if anc_cid >= self.num_commits || desc_cid >= self.num_commits || self.has_corrupt_block() {
            return None;
        }
        if anc_cid == desc_cid {
            return Some(true);
        }
        let (_, _, anc_ts, anc_gen) = self.graph_gen_at(anc_cid);
        let desc_gen = self.graph_gen_at(desc_cid).3;
        if self.has_corrupt_block() {
            return None;
        }
        if anc_gen > 0 && desc_gen > 0 && desc_gen <= anc_gen {
            return Some(false);
        }
        let monotonic = (self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0;
        let (mut seen, mut stack) = (HashSet::from([desc_cid as u32]), vec![desc_cid]);
        while let Some(u) = stack.pop() {
            if u == anc_cid {
                return (!self.has_corrupt_block()).then_some(true);
            }
            let (p0, p1, u_ts, u_gen) = self.graph_gen_at(u);
            if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                return None;
            }
            if (anc_gen > 0 && u_gen > 0 && u_gen <= anc_gen) || (monotonic && u_ts < anc_ts) {
                continue;
            }
            for p in [p0, p1] {
                if p != NONE_CID {
                    let pc = self.checked_cid(p)?;
                    if pc == anc_cid {
                        return (!self.has_corrupt_block()).then_some(true);
                    }
                    let pc_gen = self.graph_gen_at(pc).3;
                    if (anc_gen == 0 || pc_gen == 0 || pc_gen > anc_gen) && seen.insert(pc as u32) {
                        stack.push(pc);
                    }
                }
            }
        }
        (!self.has_corrupt_block()).then_some(false)
    }

    pub(super) fn collect_ancestors_from(&self, roots: &[usize]) -> Option<Vec<u64>> {
        if self.has_corrupt_block() {
            return None;
        }
        let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
        let mut stack = Vec::with_capacity(roots.len().max(16));
        for &r in roots {
            if r >= self.num_commits {
                return None;
            }
            if bit_set(&mut seen, r) {
                stack.push(r);
            }
        }
        while let Some(u) = stack.pop() {
            let (p0, p1, _) = self.graph_at(u);
            if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                return None;
            }
            for p in [p0, p1] {
                if p != NONE_CID {
                    let pc = self.checked_cid(p)?;
                    if bit_set(&mut seen, pc) {
                        stack.push(pc);
                    }
                }
            }
        }
        (!self.has_corrupt_block()).then_some(seen)
    }

    #[inline]
    pub(super) fn collect_ancestors_bitset(&self, start_cid: usize) -> Option<Vec<u64>> {
        self.collect_ancestors_from(&[start_cid])
    }

    /// Computes `(left_only, right_only, minimal_common_bases)` for `(c1, c2)`.
    ///
    /// Uses `O(k log k)` max-generation priority-queue painting when 30-bit generation numbers
    /// (`gen > 0`) are available, falling back to ancestor bitset intersection otherwise.
    pub(super) fn symdiff_and_bases_cids(
        &self,
        c1: usize,
        c2: usize,
    ) -> Option<(Vec<usize>, Vec<usize>, Vec<usize>)> {
        if c1 >= self.num_commits || c2 >= self.num_commits || self.has_corrupt_block() {
            return None;
        }
        if c1 == c2 {
            return Some((Vec::new(), Vec::new(), vec![c1]));
        }
        if let Some(fast) = self.paint_symdiff_and_bases_gen(c1, c2) {
            return (!self.has_corrupt_block()).then_some(fast);
        }
        let (a1, a2) = (self.collect_ancestors_bitset(c1)?, self.collect_ancestors_bitset(c2)?);
        let nwords = a1.len();
        let (mut left_only, mut right_only, mut common, mut any_common) =
            (Vec::new(), Vec::new(), vec![0u64; nwords], false);
        for i in 0..nwords {
            let (w1, w2) = (a1[i], a2[i]);
            push_word_cids(w1 & !w2, i, &mut left_only);
            push_word_cids(w2 & !w1, i, &mut right_only);
            common[i] = w1 & w2;
            any_common |= common[i] != 0;
        }
        if !any_common {
            return (!self.has_corrupt_block()).then_some((left_only, right_only, Vec::new()));
        }
        let (mut dominated, mut stack) = (vec![0u64; nwords], Vec::new());
        let mark_parents = |u: usize, dom: &mut [u64], st: &mut Vec<usize>| -> Option<()> {
            let (p0, p1, _) = self.graph_at(u);
            for p in [p0, p1] {
                if p != NONE_CID {
                    let pc = self.checked_cid(p)?;
                    if bit_set(dom, pc) {
                        st.push(pc);
                    }
                }
            }
            Some(())
        };
        for (wi, &word) in common.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let b = w.trailing_zeros() as usize;
                w &= w - 1;
                mark_parents((wi << 6) | b, &mut dominated, &mut stack)?;
            }
        }
        while let Some(u) = stack.pop() {
            mark_parents(u, &mut dominated, &mut stack)?;
        }
        let mut bases = Vec::new();
        for wi in 0..nwords {
            push_word_cids(common[wi] & !dominated[wi], wi, &mut bases);
        }
        (!self.has_corrupt_block()).then_some((left_only, right_only, bases))
    }

    fn paint_symdiff_and_bases_gen(
        &self,
        c1: usize,
        c2: usize,
    ) -> Option<(Vec<usize>, Vec<usize>, Vec<usize>)> {
        const LEFT: u8 = 1;
        const RIGHT: u8 = 2;
        const STALE: u8 = 4;
        const POPPED: u8 = 8;

        let (g1, g2) = (self.graph_gen_at(c1).3, self.graph_gen_at(c2).3);
        if g1 == 0 || g2 == 0 || self.has_corrupt_block() {
            return None;
        }
        let mut paint: HashMap<usize, u8> = HashMap::from([(c1, LEFT), (c2, RIGHT)]);
        let mut pq: BinaryHeap<(u32, usize)> = BinaryHeap::from([(g1, c1), (g2, c2)]);
        let mut non_stale_in_pq = 2usize;
        let (mut left_only, mut right_only, mut bases) = (Vec::new(), Vec::new(), Vec::new());

        while non_stale_in_pq > 0 {
            let Some((_, u)) = pq.pop() else { break };
            let flags = *paint.get(&u)?;
            if (flags & POPPED) != 0 {
                continue;
            }
            paint.insert(u, flags | POPPED);
            non_stale_in_pq -= usize::from((flags & STALE) == 0);
            let (p0, p1, _, u_gen) = self.graph_gen_at(u);
            if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 || u_gen == 0 {
                return None;
            }
            let prop = if (flags & STALE) != 0 {
                LEFT | RIGHT | STALE
            } else if (flags & (LEFT | RIGHT)) == (LEFT | RIGHT) {
                bases.push(u);
                LEFT | RIGHT | STALE
            } else if (flags & LEFT) != 0 {
                left_only.push(u);
                LEFT
            } else {
                right_only.push(u);
                RIGHT
            };
            if non_stale_in_pq == 0 && (prop & STALE) != 0 {
                break;
            }
            for p in [p0, p1] {
                if p == NONE_CID {
                    continue;
                }
                let pc = self.checked_cid(p)?;
                let (pc_gen, old) = (self.graph_gen_at(pc).3, *paint.get(&pc).unwrap_or(&0));
                if pc_gen == 0 || pc_gen >= u_gen || (old & POPPED) != 0 {
                    return None;
                }
                let new = old | prop;
                if old == 0 {
                    paint.insert(pc, new);
                    non_stale_in_pq += usize::from((new & STALE) == 0);
                    pq.push((pc_gen, pc));
                } else if new != old {
                    non_stale_in_pq -= usize::from((old & STALE) == 0 && (new & STALE) != 0);
                    paint.insert(pc, new);
                }
            }
        }
        (!self.has_corrupt_block()).then_some((left_only, right_only, bases))
    }

    pub fn merge_bases(&self, c1: usize, c2: usize, want_all: bool) -> Option<Vec<Oid20>> {
        let (_, _, base_cids) = self.symdiff_and_bases_cids(c1, c2)?;
        if base_cids.len() <= 1 {
            return base_cids
                .into_iter()
                .map(|c| self.checked_oid_at(c))
                .collect::<Option<Vec<_>>>()
                .filter(|_| !self.has_corrupt_block());
        }
        if !want_all {
            return None;
        }
        let mut bases: Vec<(u64, usize)> =
            base_cids.into_iter().map(|c| (self.graph_at(c).2, c)).collect();
        if self.has_corrupt_block() {
            return None;
        }
        bases.sort_by_key(|a| Reverse(a.0));
        if bases.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        bases
            .into_iter()
            .map(|(_, c)| self.checked_oid_at(c))
            .collect::<Option<Vec<_>>>()
            .filter(|_| !self.has_corrupt_block())
    }

    pub fn tips_merged_into_target(
        &self,
        target_cid: usize,
        tip_cids: &[usize],
    ) -> Option<Vec<bool>> {
        if target_cid >= self.num_commits
            || tip_cids.iter().any(|&t| t >= self.num_commits)
            || self.has_corrupt_block()
        {
            return None;
        }
        let target_gen = self.graph_gen_at(target_cid).3;
        if self.has_corrupt_block() {
            return None;
        }
        if target_gen > 0 {
            let mut min_gen = u32::MAX;
            let mut all_have_gen = true;
            for &tip in tip_cids {
                if tip != target_cid {
                    let tg = self.graph_gen_at(tip).3;
                    if tg == 0 {
                        all_have_gen = false;
                        break;
                    }
                    if tg <= target_gen {
                        min_gen = min_gen.min(tg);
                    }
                }
            }
            if self.has_corrupt_block() {
                return None;
            }
            if all_have_gen {
                if min_gen == u32::MAX {
                    return Some(tip_cids.iter().map(|&t| t == target_cid).collect());
                }
                let (mut seen, mut stack, mut aborted) =
                    (HashSet::from([target_cid as u32]), vec![target_cid], false);
                while let Some(u) = stack.pop() {
                    let (p0, p1, _, u_gen) = self.graph_gen_at(u);
                    if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                        return None;
                    }
                    if u_gen == 0 {
                        aborted = true;
                        break;
                    }
                    if u_gen <= min_gen {
                        continue;
                    }
                    for p in [p0, p1] {
                        if p != NONE_CID {
                            let pc = self.checked_cid(p)?;
                            let pc_gen = self.graph_gen_at(pc).3;
                            if pc_gen == 0 {
                                aborted = true;
                                break;
                            }
                            if pc_gen >= min_gen && seen.insert(pc as u32) {
                                stack.push(pc);
                            }
                        }
                    }
                    if aborted {
                        break;
                    }
                }
                if !aborted {
                    return (!self.has_corrupt_block())
                        .then(|| tip_cids.iter().map(|&t| seen.contains(&(t as u32))).collect());
                }
            }
        }
        let anc = self.collect_ancestors_bitset(target_cid)?;
        (!self.has_corrupt_block()).then(|| tip_cids.iter().map(|&t| bit_test(&anc, t)).collect())
    }

    pub fn symdiff_may_match_pickaxe(
        &self,
        (c1, c2): (usize, usize),
        needle: &NeedlePlan,
        path_set: Option<&PathSet>,
        icase_regex: bool,
        copies_or_rewrites: bool,
        is_grep_g: bool,
    ) -> Option<bool> {
        if c1 >= self.num_commits || c2 >= self.num_commits || self.has_corrupt_block() {
            return None;
        }
        if c1 == c2 {
            return Some(false);
        }
        let probe = compile_probe(needle)?;
        let snapshot_proves_absent = |snap_ps: Option<&PathSet>| -> bool {
            (!probe.uses_short || probe.long_only_branches.is_some())
                && self
                    .filter_revs_matching_snapshot(&[c1, c2], needle, snap_ps, icase_regex)
                    .is_some_and(|keep| !keep.iter().any(|&k| k))
        };
        if copies_or_rewrites || is_grep_g {
            let absent = snapshot_proves_absent(if copies_or_rewrites { None } else { path_set });
            return (!self.has_corrupt_block()).then_some(!absent);
        }
        let (left_only, right_only, _) = self.symdiff_and_bases_cids(c1, c2)?;
        let words = self.words_slice();
        for cid in left_only.into_iter().chain(right_only) {
            let (_, _, fl) = self.meta_at(cid);
            if (fl & (COMMIT_FLAG_SATURATED | COMMIT_FLAG_MERGE | self.rename_warn_mask)) != 0
                || (path_set.is_none_or(|ps| self.commit_matches_path_set(cid, words, ps))
                    && self.commit_matches(cid, words, Some(&probe), false, icase_regex))
            {
                let absent = snapshot_proves_absent(None);
                return (!self.has_corrupt_block()).then_some(!absent);
            }
        }
        (!self.has_corrupt_block()).then_some(false)
    }

    pub fn symdiff_bounded_for_default_renames(
        &self,
        repo: &RepoContext,
        c1: usize,
        c2: usize,
        copies_or_rewrites: bool,
    ) -> bool {
        if c1 >= self.num_commits || c2 >= self.num_commits || self.has_corrupt_block() {
            return false;
        }
        if c1 == c2 {
            return true;
        }
        let heavy_mask = COMMIT_FLAG_SATURATED
            | COMMIT_FLAG_MERGE
            | COMMIT_FLAG_RENAME_HEAVY
            | if copies_or_rewrites { COMMIT_FLAG_COPY_HEAVY } else { 0 };
        if let Some((left_only, right_only, _)) = self.symdiff_and_bases_cids(c1, c2) {
            let (mut n_commits, mut sum_words, mut heavy) = (0usize, 0usize, false);
            for cid in left_only.into_iter().chain(right_only) {
                let (_, nw, fl) = self.meta_at(cid);
                if (fl & heavy_mask) != 0 {
                    heavy = true;
                    break;
                }
                n_commits += 1;
                sum_words = sum_words.saturating_add(nw);
            }
            if !heavy
                && ((!copies_or_rewrites && n_commits <= 1) || sum_words <= 64)
                && !self.has_corrupt_block()
            {
                return true;
            }
        }
        let (Some(o1), Some(o2)) = (self.checked_oid_at(c1), self.checked_oid_at(c2)) else {
            return false;
        };
        let Some(odb) = GitOdb::open_fast(&repo.common_git_dir) else { return false };
        let (Some(t1), Some(t2)) = (odb.read_tree_oid_fast(&o1), odb.read_tree_oid_fast(&o2))
        else {
            return false;
        };
        let mut out = Vec::new();
        if odb.diff_trees_with_paths_checked(Some(&t1), Some(&t2), 1999, &mut out)
            != TreeDiffOutcome::Ok
        {
            return false;
        }
        let (mut adds, mut dels, mut mods) = (0usize, 0usize, 0usize);
        for pc in &out {
            match pc.change {
                FileChange::Added { .. } => adds += 1,
                FileChange::Deleted { .. } => dels += 1,
                FileChange::Modified { old_mode, new_mode, .. } => {
                    if (old_mode & 0o170000) != (new_mode & 0o170000) {
                        (adds, dels) = (adds + 1, dels + 1);
                    } else {
                        mods += 1;
                    }
                }
            }
        }
        if copies_or_rewrites {
            (adds + mods).saturating_mul(dels + mods) <= 160_000
        } else {
            adds.saturating_mul(dels) <= 160_000
        }
    }

    /// Memoized post-order DAG reachability evaluator (`0 = expand`, `1 = prune negative`,
    /// `2 = immediate positive`).
    fn eval_ancestral_predicate(
        &self,
        queries: &[usize],
        state: &mut [u8],
        mut classify: impl FnMut(usize, u64, u32) -> u8,
    ) -> Option<Vec<bool>> {
        let mut call_stack: Vec<(usize, bool)> = Vec::new();
        let mut out = Vec::with_capacity(queries.len());
        for &q in queries {
            if q >= self.num_commits {
                return None;
            }
            if state[q] == 0 {
                call_stack.push((q, false));
                while let Some((u, expanded)) = call_stack.pop() {
                    let (p0, p1, u_ts, u_gen) = self.graph_gen_at(u);
                    if !expanded {
                        if state[u] != 0 {
                            continue;
                        }
                        let c = classify(u, u_ts, u_gen);
                        if c == 2 {
                            state[u] = 2;
                            continue;
                        }
                        if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                            return None;
                        }
                        if c == 1 {
                            state[u] = 1;
                            continue;
                        }
                        state[u] = 3;
                        call_stack.push((u, true));
                        for p in [p0, p1] {
                            if p != NONE_CID {
                                let pc = self.checked_cid(p)?;
                                if state[pc] == 3 {
                                    return None;
                                }
                                if state[pc] == 2 {
                                    state[u] = 2;
                                    break;
                                }
                                if state[pc] == 0 {
                                    call_stack.push((pc, false));
                                }
                            }
                        }
                    } else if state[u] == 3 {
                        let hit = [p0, p1]
                            .into_iter()
                            .any(|p| p != NONE_CID && state.get(p as usize) == Some(&2));
                        state[u] = if hit { 2 } else { 1 };
                    }
                }
            }
            out.push(state[q] == 2);
        }
        (!self.has_corrupt_block()).then_some(out)
    }

    pub fn tips_containing_target(
        &self,
        target_cid: usize,
        tip_cids: &[usize],
    ) -> Option<Vec<bool>> {
        if target_cid >= self.num_commits || self.has_corrupt_block() {
            return None;
        }
        let monotonic = (self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0;
        let (_, _, target_ts, target_gen) = self.graph_gen_at(target_cid);
        if self.has_corrupt_block() {
            return None;
        }
        let mut state = vec![0u8; self.num_commits];
        state[target_cid] = 2;
        self.eval_ancestral_predicate(tip_cids, &mut state, |_, u_ts, u_gen| {
            u8::from(
                (target_gen > 0 && u_gen > 0 && u_gen <= target_gen)
                    || (monotonic && u_ts < target_ts),
            )
        })
    }

    pub fn filter_revs_matching_snapshot(
        &self,
        rev_cids: &[usize],
        needle: &NeedlePlan,
        path_set: Option<&PathSet>,
        icase_regex: bool,
    ) -> Option<Vec<bool>> {
        let probe = compile_probe(needle)?;
        let words = self.words_slice();
        if rev_cids.iter().any(|&r| r >= self.num_commits) {
            return None;
        }
        let local_match = |cid: usize| -> bool {
            let (w_off, n_words, flags) = self.meta_at(cid);
            path_set.is_none_or(|ps| self.commit_matches_path_set(cid, words, ps))
                && ((flags & COMMIT_FLAG_SATURATED) != 0
                    || (icase_regex && (flags & COMMIT_FLAG_ICASE_FOLD) != 0)
                    || self.probe_matches_commit_content(w_off, n_words, flags, words, &probe))
        };

        let mut precomputed_hits: Option<Vec<u64>> = None;
        // A full index scan only pays for itself when several revs share it; a single rev is better
        // off with the lazy walk below, which stops at its first hit.
        if rev_cids.len() > 1 && self.num_commits >= 512 {
            let mut bits = vec![0u64; self.num_commits.div_ceil(64)];
            let mut any_hit = false;
            for cid in 0..self.num_commits {
                if local_match(cid) {
                    bit_set(&mut bits, cid);
                    any_hit = true;
                }
            }
            if !any_hit {
                self.collect_ancestors_from(rev_cids)?;
                return (!self.has_corrupt_block()).then_some(vec![false; rev_cids.len()]);
            }
            precomputed_hits = Some(bits);
        }

        let mut state = vec![0u8; self.num_commits];
        let out = self.eval_ancestral_predicate(rev_cids, &mut state, |u, _, _| {
            let hit = precomputed_hits
                .as_deref()
                .map_or_else(|| local_match(u), |bits| bit_test(bits, u));
            if hit { 2 } else { 0 }
        })?;
        (!self.has_corrupt_block()).then_some(out)
    }
}

pub(super) fn trees_same_on_path_set_memo(
    odb: &GitOdb,
    t1: &Oid20,
    t2: &Oid20,
    path_set: &PathSet,
    memo: &mut HashMap<(Oid20, usize), Option<(u32, Oid20)>>,
) -> Option<bool> {
    if t1 == t2 {
        return Some(true);
    }
    for (idx, s) in path_set.specs.iter().enumerate() {
        let mut lookup = |t: &Oid20| -> Option<Option<(u32, Oid20)>> {
            if let Some(&cached) = memo.get(&(*t, idx)) {
                return Some(cached);
            }
            let comps: Vec<&[u8]> = s.comps.iter().map(Vec::as_slice).collect();
            let v = odb.lookup_tree_path_entry(t, &comps, s.dir_only)?;
            memo.insert((*t, idx), v);
            Some(v)
        };
        let (e1, e2) = (lookup(t1)?, lookup(t2)?);
        if e1 != e2
            && (!e1.is_none_or(|(m, _)| is_tree_mode(m))
                || !e2.is_none_or(|(m, _)| is_tree_mode(m))
                || !odb.subtrees_treesame_canonical(
                    e1.as_ref().map(|(_, o)| o),
                    e2.as_ref().map(|(_, o)| o),
                )?)
        {
            return Some(false);
        }
    }
    Some(true)
}
