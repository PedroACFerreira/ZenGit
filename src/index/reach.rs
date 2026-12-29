//! Zero-spawn DAG reachability (`is_ancestor`, `merge_bases`, `--merged`, `--contains`),
//! untouched `p0`-chain jumping (`blame`, `last-modified`), symmetric-difference pickaxe
//! pruning (`git diff -S/-G`), and memoized historical snapshot pruning (`git grep <rev>`).

use std::{cmp::Reverse, collections::HashMap};

use crate::{
    needle::{DIFF_META_PATH_ADD, NeedlePlan, diff_meta_path_grams4},
    odb::{FileChange, GitOdb, Oid20, TreeDiffOutcome, is_tree_mode},
};

use super::{
    COMMIT_FLAG_COPY_HEAVY, COMMIT_FLAG_ICASE_FOLD, COMMIT_FLAG_MERGE, COMMIT_FLAG_RENAME_HEAVY,
    COMMIT_FLAG_SATURATED, MappedIndex, NONE_CID, PARENT_UNINDEXED_BIT, REPO_FLAG_CLOCK_SKEW,
    RepoContext,
    probe::{PathSet, compile_probe, compile_query_gram},
};

impl MappedIndex {
    pub(super) fn any_cid_may_follow_rename(
        &self,
        repo: &RepoContext,
        cids: &[usize],
        path_set: &PathSet,
        first_parent_merges: bool,
    ) -> bool {
        let Some(exact) = path_set.exact_repo_paths() else {
            return true;
        };
        if exact.len() != 1 || exact[0].1 {
            return true;
        }
        let add_path_qgs =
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
                } else {
                    if merge_cids.len() >= 64 {
                        return true;
                    }
                    merge_cids.push((cid, fl));
                }
                continue;
            }
            if !self.commit_matches_path_set(cid, words, path_set) {
                continue;
            }
            if (fl & COMMIT_FLAG_SATURATED) != 0 {
                return true;
            }
            if n_words == 0 || self.graph_at(cid).0 == NONE_CID {
                continue;
            }
            let Some(slice) = w_off
                .checked_add(n_words)
                .and_then(|end| words.get(w_off..end))
            else {
                return true;
            };
            let nw = n_words as u64;
            let added_path = add_path_qgs.iter().all(|qg| {
                let idx = ((qg.h32 * nw) >> 32) as usize;
                if !self.ensure_word_verified(w_off + idx) {
                    return true;
                }
                (u64::from_le(slice[idx]) & qg.mask) == qg.mask
            });
            if added_path {
                return true;
            }
        }
        if self.has_corrupt_block() {
            return true;
        }
        !self.follow_merges_cannot_rename(repo, &merge_cids, &exact[0].0)
    }

    pub fn jump_untouched_p0_chain(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
    ) -> Option<usize> {
        self.jump_untouched_p0_chain_inner(start_cid, stop_at_cid, path_set, false)
            .map(|(cid, _)| cid)
    }

    pub fn jump_untouched_p0_chain_with_stop(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
    ) -> Option<(usize, bool)> {
        self.jump_untouched_p0_chain_inner(start_cid, stop_at_cid, path_set, false)
    }

    pub fn jump_untouched_p0_chain_before_stop(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
    ) -> Option<usize> {
        self.jump_untouched_p0_chain_inner(start_cid, stop_at_cid, path_set, true)
            .map(|(cid, _)| cid)
    }

    fn jump_untouched_p0_chain_inner(
        &self,
        start_cid: usize,
        stop_at_cid: Option<usize>,
        path_set: &PathSet,
        stop_before: bool,
    ) -> Option<(usize, bool)> {
        if start_cid >= self.num_commits {
            return None;
        }
        let stop_anc = match stop_at_cid {
            Some(sc) => Some(self.collect_ancestors_bitset(sc)?),
            None => None,
        };
        let in_stop_anc = |cid: usize| -> bool {
            stop_anc
                .as_ref()
                .is_some_and(|anc| (anc[cid >> 6] & (1u64 << (cid & 63))) != 0)
        };
        if in_stop_anc(start_cid) {
            return Some((start_cid, true));
        }
        let words = self.words_slice();
        let mut cur = start_cid;
        let mut hit_stop = false;
        loop {
            let (_, _, fl) = self.meta_at(cur);
            if (fl & COMMIT_FLAG_SATURATED) != 0 {
                break;
            }
            if stop_anc.is_some() && (fl & COMMIT_FLAG_MERGE) != 0 {
                break;
            }
            let (p0, _, _) = self.graph_at(cur);
            if (p0 & PARENT_UNINDEXED_BIT) != 0 || p0 == NONE_CID {
                break;
            }
            if self.commit_matches_path_set(cur, words, path_set) {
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
        if self.has_corrupt_block() {
            return None;
        }
        Some((cur, hit_stop))
    }

    pub fn is_ancestor(&self, anc_cid: usize, desc_cid: usize) -> Option<bool> {
        if anc_cid >= self.num_commits || desc_cid >= self.num_commits {
            return None;
        }
        if anc_cid == desc_cid {
            return Some(true);
        }
        let monotonic = (self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0;
        let (_, _, anc_ts) = self.graph_at(anc_cid);
        let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
        let mut stack = vec![desc_cid];
        seen[desc_cid >> 6] |= 1u64 << (desc_cid & 63);
        while let Some(u) = stack.pop() {
            if u == anc_cid {
                return Some(true);
            }
            let (p0, p1, u_ts) = self.graph_at(u);
            if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                return None;
            }
            if monotonic && u_ts < anc_ts {
                continue;
            }
            for p in [p0, p1] {
                if p != NONE_CID {
                    let pc = p as usize;
                    if pc >= self.num_commits {
                        return None;
                    }
                    if pc == anc_cid {
                        return Some(true);
                    }
                    let w = pc >> 6;
                    let m = 1u64 << (pc & 63);
                    if (seen[w] & m) == 0 {
                        seen[w] |= m;
                        stack.push(pc);
                    }
                }
            }
        }
        Some(false)
    }

    pub(super) fn collect_ancestors_bitset(&self, start_cid: usize) -> Option<Vec<u64>> {
        if start_cid >= self.num_commits {
            return None;
        }
        let mut seen = vec![0u64; self.num_commits.div_ceil(64)];
        let mut stack = vec![start_cid];
        seen[start_cid >> 6] |= 1u64 << (start_cid & 63);
        while let Some(u) = stack.pop() {
            let (p0, p1, _) = self.graph_at(u);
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
                        stack.push(pc);
                    }
                }
            }
        }
        Some(seen)
    }

    pub fn merge_bases(&self, c1: usize, c2: usize, want_all: bool) -> Option<Vec<Oid20>> {
        if c1 >= self.num_commits || c2 >= self.num_commits {
            return None;
        }
        if c1 == c2 {
            return Some(vec![self.oid_at(c1)]);
        }
        let a1 = self.collect_ancestors_bitset(c1)?;
        let a2 = self.collect_ancestors_bitset(c2)?;
        let nwords = a1.len();
        let mut common = vec![0u64; nwords];
        let mut any_common = false;
        for i in 0..nwords {
            common[i] = a1[i] & a2[i];
            any_common |= common[i] != 0;
        }
        if !any_common {
            return Some(Vec::new());
        }
        let mut dominated = vec![0u64; nwords];
        let mut stack = Vec::new();
        for (wi, &word) in common.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let b = w.trailing_zeros() as usize;
                w &= w - 1;
                let u = (wi << 6) | b;
                let (p0, p1, _) = self.graph_at(u);
                for p in [p0, p1] {
                    if p != NONE_CID {
                        let pc = p as usize;
                        let pw = pc >> 6;
                        let pm = 1u64 << (pc & 63);
                        if (dominated[pw] & pm) == 0 {
                            dominated[pw] |= pm;
                            stack.push(pc);
                        }
                    }
                }
            }
        }
        while let Some(u) = stack.pop() {
            let (p0, p1, _) = self.graph_at(u);
            for p in [p0, p1] {
                if p != NONE_CID {
                    let pc = p as usize;
                    let pw = pc >> 6;
                    let pm = 1u64 << (pc & 63);
                    if (dominated[pw] & pm) == 0 {
                        dominated[pw] |= pm;
                        stack.push(pc);
                    }
                }
            }
        }
        let mut bases: Vec<(u64, usize)> = Vec::new();
        for wi in 0..nwords {
            let mut maximal = common[wi] & !dominated[wi];
            while maximal != 0 {
                let b = maximal.trailing_zeros() as usize;
                maximal &= maximal - 1;
                let cid = (wi << 6) | b;
                let (_, _, ts) = self.graph_at(cid);
                bases.push((ts, cid));
            }
        }
        if bases.len() <= 1 {
            return Some(bases.into_iter().map(|(_, c)| self.oid_at(c)).collect());
        }
        if !want_all {
            return None;
        }
        bases.sort_by_key(|a| Reverse(a.0));
        if bases.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(bases.into_iter().map(|(_, c)| self.oid_at(c)).collect())
    }

    pub fn tips_merged_into_target(
        &self,
        target_cid: usize,
        tip_cids: &[usize],
    ) -> Option<Vec<bool>> {
        let anc = self.collect_ancestors_bitset(target_cid)?;
        let mut out = Vec::with_capacity(tip_cids.len());
        for &tip in tip_cids {
            if tip >= self.num_commits {
                return None;
            }
            out.push((anc[tip >> 6] & (1u64 << (tip & 63))) != 0);
        }
        Some(out)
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
            let snap_ps = if copies_or_rewrites { None } else { path_set };
            if snapshot_proves_absent(snap_ps) {
                return Some(false);
            }
            return Some(true);
        }
        let a1 = self.collect_ancestors_bitset(c1)?;
        let a2 = self.collect_ancestors_bitset(c2)?;
        let words = self.words_slice();
        for (wi, (&w1, &w2)) in a1.iter().zip(a2.iter()).enumerate() {
            let mut diff = w1 ^ w2;
            while diff != 0 {
                let b = diff.trailing_zeros() as usize;
                diff &= diff - 1;
                let cid = (wi << 6) | b;
                let (_, _, fl) = self.meta_at(cid);
                if (fl & (COMMIT_FLAG_SATURATED | COMMIT_FLAG_MERGE | self.rename_warn_mask)) != 0 {
                    return Some(!snapshot_proves_absent(None));
                }
                if let Some(ps) = path_set
                    && !self.commit_matches_path_set(cid, words, ps)
                {
                    continue;
                }
                if self.commit_matches(cid, words, Some(&probe), false, icase_regex) {
                    return Some(!snapshot_proves_absent(None));
                }
            }
        }
        if self.has_corrupt_block() {
            return None;
        }
        Some(false)
    }

    pub fn symdiff_bounded_for_default_renames(
        &self,
        repo: &RepoContext,
        c1: usize,
        c2: usize,
        copies_or_rewrites: bool,
    ) -> bool {
        if c1 == c2 {
            return true;
        }
        let heavy_mask = if copies_or_rewrites {
            COMMIT_FLAG_SATURATED
                | COMMIT_FLAG_MERGE
                | COMMIT_FLAG_RENAME_HEAVY
                | COMMIT_FLAG_COPY_HEAVY
        } else {
            COMMIT_FLAG_SATURATED | COMMIT_FLAG_MERGE | COMMIT_FLAG_RENAME_HEAVY
        };
        if let Some(a1) = self.collect_ancestors_bitset(c1)
            && let Some(a2) = self.collect_ancestors_bitset(c2)
        {
            let mut n_commits = 0usize;
            let mut sum_words = 0usize;
            let mut heavy = false;
            for (wi, (&w1, &w2)) in a1.iter().zip(a2.iter()).enumerate() {
                let mut diff = w1 ^ w2;
                while diff != 0 {
                    let b = diff.trailing_zeros() as usize;
                    diff &= diff - 1;
                    let cid = (wi << 6) | b;
                    let (_, nw, fl) = self.meta_at(cid);
                    if (fl & heavy_mask) != 0 {
                        heavy = true;
                        break;
                    }
                    n_commits += 1;
                    sum_words = sum_words.saturating_add(nw);
                }
                if heavy {
                    break;
                }
            }
            if !heavy
                && ((!copies_or_rewrites && n_commits <= 1) || sum_words <= 64)
                && !self.has_corrupt_block()
            {
                return true;
            }
        }
        let oid1 = self.oid_at(c1);
        let oid2 = self.oid_at(c2);
        let Some(odb) = GitOdb::open_fast(&repo.common_git_dir) else {
            return false;
        };
        let (Some(t1), Some(t2)) = (odb.read_tree_oid_fast(&oid1), odb.read_tree_oid_fast(&oid2))
        else {
            return false;
        };
        let mut out = Vec::new();
        odb.diff_trees_with_paths_checked(Some(&t1), Some(&t2), 1999, &mut out)
            == TreeDiffOutcome::Ok
            && {
                let mut adds = 0usize;
                let mut dels = 0usize;
                let mut mods = 0usize;
                for pc in &out {
                    match pc.change {
                        FileChange::Added { .. } => adds += 1,
                        FileChange::Deleted { .. } => dels += 1,
                        FileChange::Modified {
                            old_mode, new_mode, ..
                        } => {
                            if (old_mode & 0o170000) != (new_mode & 0o170000) {
                                adds += 1;
                                dels += 1;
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
    }

    pub fn tips_containing_target(
        &self,
        target_cid: usize,
        tip_cids: &[usize],
    ) -> Option<Vec<bool>> {
        if target_cid >= self.num_commits {
            return None;
        }
        let monotonic = (self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0;
        let (_, _, target_ts) = self.graph_at(target_cid);
        let mut state = vec![0u8; self.num_commits];
        state[target_cid] = 2;
        let mut call_stack: Vec<(usize, bool)> = Vec::new();
        let mut out = Vec::with_capacity(tip_cids.len());
        for &tip in tip_cids {
            if tip >= self.num_commits {
                return None;
            }
            if state[tip] == 0 {
                call_stack.push((tip, false));
                while let Some((u, expanded)) = call_stack.pop() {
                    if state[u] != 0 {
                        continue;
                    }
                    let (p0, p1, u_ts) = self.graph_at(u);
                    if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                        return None;
                    }
                    if monotonic && u_ts < target_ts {
                        state[u] = 1;
                        continue;
                    }
                    if !expanded {
                        call_stack.push((u, true));
                        for p in [p0, p1] {
                            if p != NONE_CID {
                                let pc = p as usize;
                                if pc >= self.num_commits {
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
                    } else {
                        let mut found = false;
                        for p in [p0, p1] {
                            if p != NONE_CID && state[p as usize] == 2 {
                                found = true;
                                break;
                            }
                        }
                        state[u] = if found { 2 } else { 1 };
                    }
                }
            }
            out.push(state[tip] == 2);
        }
        Some(out)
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
        for &rev in rev_cids {
            if rev >= self.num_commits {
                return None;
            }
        }
        let local_match = |cid: usize| -> bool {
            let (w_off, n_words, flags) = self.meta_at(cid);
            if let Some(ps) = path_set
                && !self.commit_matches_path_set(cid, words, ps)
            {
                return false;
            }
            if (flags & COMMIT_FLAG_SATURATED) != 0
                || (icase_regex && (flags & COMMIT_FLAG_ICASE_FOLD) != 0)
            {
                return true;
            }
            self.probe_matches_commit_content(w_off, n_words, flags, words, &probe)
        };

        let mut precomputed_hits: Option<Vec<u64>> = None;
        if self.num_commits >= 512 {
            let mut bits = vec![0u64; self.num_commits.div_ceil(64)];
            let mut any_hit = false;
            for cid in 0..self.num_commits {
                if local_match(cid) {
                    bits[cid >> 6] |= 1u64 << (cid & 63);
                    any_hit = true;
                }
            }
            if !any_hit {
                let mut seen = vec![0u64; bits.len()];
                let mut stack = Vec::new();
                for &rev in rev_cids {
                    if rev >= self.num_commits {
                        return None;
                    }
                    let mask = 1u64 << (rev & 63);
                    if (seen[rev >> 6] & mask) == 0 {
                        seen[rev >> 6] |= mask;
                        stack.push(rev);
                    }
                }
                while let Some(u) = stack.pop() {
                    let (p0, p1, _) = self.graph_at(u);
                    if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                        return None;
                    }
                    for p in [p0, p1] {
                        if p != NONE_CID {
                            let pc = p as usize;
                            if pc >= self.num_commits {
                                return None;
                            }
                            let mask = 1u64 << (pc & 63);
                            if (seen[pc >> 6] & mask) == 0 {
                                seen[pc >> 6] |= mask;
                                stack.push(pc);
                            }
                        }
                    }
                }
                return (!self.has_corrupt_block()).then_some(vec![false; rev_cids.len()]);
            }
            precomputed_hits = Some(bits);
        }

        let mut state = vec![0u8; self.num_commits];
        let mut call_stack: Vec<(usize, bool)> = Vec::new();
        let mut out = Vec::with_capacity(rev_cids.len());

        for &rev in rev_cids {
            if state[rev] == 0 {
                call_stack.push((rev, false));
                while let Some((u, expanded)) = call_stack.pop() {
                    if state[u] != 0 {
                        continue;
                    }
                    if !expanded {
                        let hit = match &precomputed_hits {
                            Some(bits) => (bits[u >> 6] & (1u64 << (u & 63))) != 0,
                            None => local_match(u),
                        };
                        if hit {
                            state[u] = 2;
                            continue;
                        }
                        let (p0, p1, _) = self.graph_at(u);
                        if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                            return None;
                        }
                        call_stack.push((u, true));
                        for p in [p0, p1] {
                            if p != NONE_CID {
                                let pc = p as usize;
                                if pc >= self.num_commits {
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
                    } else {
                        let (p0, p1, _) = self.graph_at(u);
                        let mut found = false;
                        for p in [p0, p1] {
                            if p != NONE_CID && state[p as usize] == 2 {
                                found = true;
                                break;
                            }
                        }
                        state[u] = if found { 2 } else { 1 };
                    }
                }
            }
            out.push(state[rev] == 2);
        }
        if self.has_corrupt_block() {
            return None;
        }
        Some(out)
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
        let e1 = if let Some(&cached) = memo.get(&(*t1, idx)) {
            cached
        } else {
            let comps: Vec<&[u8]> = s.comps.iter().map(Vec::as_slice).collect();
            let v = odb.lookup_tree_path_entry(t1, &comps, s.dir_only)?;
            memo.insert((*t1, idx), v);
            v
        };
        let e2 = if let Some(&cached) = memo.get(&(*t2, idx)) {
            cached
        } else {
            let comps: Vec<&[u8]> = s.comps.iter().map(Vec::as_slice).collect();
            let v = odb.lookup_tree_path_entry(t2, &comps, s.dir_only)?;
            memo.insert((*t2, idx), v);
            v
        };
        if e1 != e2 {
            let e1_dir = e1.is_none_or(|(m, _)| is_tree_mode(m));
            let e2_dir = e2.is_none_or(|(m, _)| is_tree_mode(m));
            if !e1_dir || !e2_dir {
                return Some(false);
            }
            if !odb.subtrees_treesame_canonical(
                e1.as_ref().map(|(_, o)| o),
                e2.as_ref().map(|(_, o)| o),
            )? {
                return Some(false);
            }
        }
    }
    Some(true)
}
