//! Zero-spawn `HEAD`, revision-range, `--all`/`--branches`/`--tags`/`--remotes`, and
//! commit-count walks over `ZGITIDX1`.

use std::{collections::BinaryHeap, ffi::OsString};

use crate::{
    log_engine::FilterSpec,
    needle::NeedlePlan,
    odb::{GitOdb, Oid20, ZERO_OID},
};

use super::{
    COMMIT_FLAG_MERGE, MappedIndex, NONE_CID, PARENT_UNINDEXED_BIT, REPO_FLAG_CLOCK_SKEW,
    RepoContext, bit_set, bit_test,
    probe::{CheapProbeTracker, CompiledProbe, PathSet, compile_probe},
    refs::{for_each_other_worktree_head, next_rev_hop, resolve_unique_dwim},
    weighted_cand_words,
};

pub struct FilteredHeadWalk {
    pub candidates: Vec<Oid20>,
    pub cand_words: usize,
    pub fallback_probe: Option<Oid20>,
    pub warn_only_oids: Vec<Oid20>,
    pub all_rename_warn_oids: Vec<Oid20>,
    pub any_real_rename_heavy: bool,
}

pub enum PathWalkResult {
    Filtered(Vec<Oid20>, usize, Option<Oid20>),
    PreferNativeBdat,
    FallbackStage1,
}

pub(super) struct GraphPathWalkArgs<'a> {
    pub repo: &'a RepoContext,
    pub ps: &'a PathSet,
    pub plan: &'a NeedlePlan,
    pub probe: Option<&'a CompiledProbe>,
    pub walk_cids: Vec<usize>,
    pub pos_cids: &'a [usize],
    pub neg_cids: &'a [usize],
    pub unint: &'a [u64],
    pub first_parent: bool,
    pub reverse: bool,
    pub no_merges: bool,
    pub eff_include_merges: bool,
    pub icase_regex: bool,
    pub follow: bool,
    pub full_history: bool,
    pub saw_ts_tie: bool,
    pub had_commits: bool,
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

impl MappedIndex {
    pub fn estimate_head_hit_permille(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<u32> {
        let sample = self.cached_walk_prefix(repo, head_oid, 512).filter(|s| !s.is_empty())?;
        let (probe, words) = (compile_probe(plan), self.words_slice());
        let hits = sample
            .iter()
            .filter(|&&c| {
                self.commit_matches(c, words, probe.as_ref(), include_merges, icase_regex)
            })
            .count();
        Some(((hits * 1000) / sample.len()) as u32)
    }

    #[inline]
    fn prefetch_words_for_cid(&self, words: &[u64], cid: usize, lead_h32: Option<u32>) {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if cid < self.num_commits {
            let (w_off, nw, _) = self.meta_at(cid);
            if nw > 0 {
                let idx = lead_h32.map_or(0, |h| (((h as u64) * (nw as u64)) >> 32) as usize);
                if let Some(word) = w_off.checked_add(idx).and_then(|pos| words.get(pos)) {
                    #[cfg(target_arch = "x86_64")]
                    unsafe {
                        core::arch::x86_64::_mm_prefetch(
                            std::ptr::from_ref(word).cast::<i8>(),
                            core::arch::x86_64::_MM_HINT_T0,
                        );
                    }
                    #[cfg(target_arch = "aarch64")]
                    unsafe {
                        core::arch::asm!(
                            "prfm pldl1keep, [{p}]",
                            p = in(reg) std::ptr::from_ref(word),
                            options(nostack, readonly, preserves_flags),
                        );
                    }
                }
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = (words, cid, lead_h32);
    }

    pub(super) fn fallback_probe_for_walk(
        &self,
        walk_cids: &[usize],
        no_merges: bool,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<Oid20> {
        self.cheapest_non_matching_from_cids(
            walk_cids
                .iter()
                .copied()
                .filter(|&c| !no_merges || (self.meta_at(c).2 & COMMIT_FLAG_MERGE) == 0)
                .rev()
                .take(256),
            plan,
            include_merges,
            icase_regex,
        )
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
        const PREFETCH_DIST: usize = 8;
        if self.has_corrupt_block() || !self.ensure_core_verified() {
            return None;
        }
        if cids.size_hint().0 >= 1_024 {
            self.advise_words_sequential();
        }
        let (probe, words) = (compile_probe(plan), self.words_slice());
        let lead_h32 =
            self.meta_probe.as_ref().or(probe.as_ref()).and_then(CompiledProbe::lead_hash32);
        let monotonic_min_ts =
            ((self.repo_flags & REPO_FLAG_CLOCK_SKEW) == 0).then_some(self.min_commit_ts).flatten();
        let (mut out, mut warn_only_oids, mut all_rename_warn_oids) =
            (Vec::new(), Vec::new(), Vec::new());
        let (mut any_real_rename_heavy, mut cand_words) = (false, 0usize);
        let mut tracker = CheapProbeTracker::default();
        for (step, cid_opt) in cids.enumerate() {
            let cid = cid_opt?;
            if let Some(fcid) = peek_ahead(step + PREFETCH_DIST) {
                self.prefetch_words_for_cid(words, fcid, lead_h32);
            }
            if monotonic_min_ts.is_some_and(|min_ts| self.graph_at(cid).2 < min_ts) {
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
                    if (fl & self.rename_warn_mask) != 0 {
                        all_rename_warn_oids.push(oid);
                    }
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
            all_rename_warn_oids,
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
            |fpos| (fpos < self.head_walk_len).then(|| self.walk_cid_at(fpos)).flatten(),
            plan,
            include_merges,
            icase_regex,
        )
    }

    pub fn count_cached_head_walk(&self, repo: &RepoContext, head_oid: &Oid20) -> Option<usize> {
        if self.has_corrupt_block()
            || self.min_commit_ts.is_some()
            || self.max_commit_ts.is_some()
            || !repo.object_exists_in_odb(head_oid)
        {
            return None;
        }
        let keep_merge = |cid: usize| {
            let is_m = (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) != 0;
            !(self.exclude_merges && is_m) && !(self.only_merges && !is_m)
        };
        if *head_oid == self.head_oid {
            if self.head_walk_len == 0 {
                return None;
            }
            if !self.exclude_merges && !self.only_merges {
                return Some(self.head_walk_len);
            }
            let mut cnt = 0usize;
            for pos in 0..self.head_walk_len {
                cnt += usize::from(keep_merge(self.walk_cid_at(pos)?));
            }
            return (!self.has_corrupt_block()).then_some(cnt);
        }
        let cids = self.cached_walk_cids(repo, head_oid)?;
        let cnt = if !self.exclude_merges && !self.only_merges {
            cids.len()
        } else {
            cids.into_iter().filter(|&cid| keep_merge(cid)).count()
        };
        (!self.has_corrupt_block()).then_some(cnt)
    }

    pub fn filter_cached_head_walk(
        &self,
        repo: &RepoContext,
        head_oid: &Oid20,
        plan: &NeedlePlan,
        include_merges: bool,
        icase_regex: bool,
    ) -> Option<FilteredHeadWalk> {
        if !repo.object_exists_in_odb(head_oid) {
            return None;
        }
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
        if flag == b"--all"
            && ["refs/bisect", "refs/rewritten", "refs/worktree"]
                .iter()
                .any(|s| repo.git_dir.join(s).exists() || repo.common_git_dir.join(s).exists())
        {
            return None;
        }
        let refs = repo.list_refs_under_prefix(prefix)?;
        let odb = GitOdb::open_with_verified_fp(&repo.common_git_dir, Some(self.cg_fp))?;
        let mut out = Vec::with_capacity(refs.len() + 2);
        for (name, oid) in refs {
            if flag == b"--all"
                && ["refs/bisect/", "refs/rewritten/", "refs/worktree/"]
                    .iter()
                    .any(|p| name.starts_with(p))
            {
                return None;
            }
            if !odb.object_exists_fast(&oid) {
                return None;
            }
            if let Some(cid) = self.lookup_oid(&oid) {
                out.push(cid);
                continue;
            }
            let peeled = odb.peel_any_tag(&oid)?;
            if !odb.object_exists_fast(&peeled) {
                return None;
            }
            if let Some(cid) = self.lookup_oid(&peeled) {
                out.push(cid);
            } else if odb.read_commit(&peeled).is_some() {
                return None;
            }
        }
        if flag == b"--all" {
            if let Some(h) = repo.head_oid.filter(|&o| o != ZERO_OID) {
                if !odb.object_exists_fast(&h) {
                    return None;
                }
                out.push(self.lookup_oid(&h)?);
            }
            for_each_other_worktree_head(repo, true, |hd| {
                odb.object_exists_fast(&hd).then_some(())?;
                out.push(self.lookup_oid(&hd)?);
                Some(())
            })?;
        }
        out.sort_unstable();
        out.dedup();
        Some(out)
    }

    #[inline]
    fn resolve_range_pair(
        &self,
        repo: &RepoContext,
        lhs: &str,
        rhs: &str,
    ) -> Option<(usize, usize)> {
        if lhs.ends_with('.') || rhs.starts_with('.') || rhs.contains("..") {
            return None;
        }
        let l = self.resolve_rev_cid(repo, if lhs.is_empty() { "HEAD" } else { lhs })?;
        let r = self.resolve_rev_cid(repo, if rhs.is_empty() { "HEAD" } else { rhs })?;
        Some((l, r))
    }

    fn parse_graph_walk_revs(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<ParsedGraphWalkRevs> {
        let (mut first_parent, mut reverse, mut no_merges) = (false, false, false);
        let (mut full_history, mut follow, mut not_mode, mut saw_rev_gen) =
            (false, false, false, false);
        let (mut pos_cids, mut neg_cids) = (Vec::new(), Vec::new());

        for arg in walk_args {
            let b = arg.as_encoded_bytes();
            let (pos_dst, neg_dst) = if not_mode {
                (&mut neg_cids, &mut pos_cids)
            } else {
                (&mut pos_cids, &mut neg_cids)
            };
            match b {
                b"--first-parent" => first_parent = true,
                b"--reverse" => reverse = !reverse,
                b"--no-merges" => no_merges = true,
                b"--full-history" => full_history = true,
                b"--follow" => (follow, full_history) = (true, true),
                b"--not" => not_mode = !not_mode,
                b"--all" | b"--branches" | b"--tags" | b"--remotes" => {
                    saw_rev_gen = true;
                    pos_dst.extend(self.collect_ref_generator_cids(repo, b)?);
                }
                _ => {
                    if b.is_empty()
                        || b.starts_with(b"-")
                        || b.starts_with(b":")
                        || b.windows(2).any(|w| matches!(w, b"^!" | b"^-" | b"@{" | b"^{"))
                        || (!had_dashdash && repo.work_base.join(arg).symlink_metadata().is_ok())
                    {
                        return None;
                    }
                    let s = std::str::from_utf8(b).ok()?;
                    if let Some((lhs, rhs)) = s.split_once("...") {
                        if not_mode {
                            return None;
                        }
                        let (l_cid, r_cid) = self.resolve_range_pair(repo, lhs, rhs)?;
                        let (_, _, bases) = self.symdiff_and_bases_cids(l_cid, r_cid)?;
                        pos_dst.extend([l_cid, r_cid]);
                        neg_dst.extend(bases);
                    } else if let Some((lhs, rhs)) = s.split_once("..") {
                        let (l_cid, r_cid) = self.resolve_range_pair(repo, lhs, rhs)?;
                        pos_dst.push(r_cid);
                        neg_dst.push(l_cid);
                    } else if let Some(neg_spec) = s.strip_prefix('^') {
                        neg_dst.push(
                            self.resolve_rev_cid(
                                repo,
                                (!neg_spec.is_empty()).then_some(neg_spec)?,
                            )?,
                        );
                    } else {
                        pos_dst.push(self.resolve_rev_cid(repo, s)?);
                    }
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

    /// Normalizes positive tips (`HEAD` default if empty, deduped, `--first-parent` arity check).
    /// Returns `Some(false)` when an empty `--branches`/`--tags`/`--remotes`/`--all` generator yields 0 commits.
    fn normalize_pos_cids(
        &self,
        repo: &RepoContext,
        pos_cids: &mut Vec<usize>,
        neg_cids: &[usize],
        saw_rev_gen: bool,
        first_parent: bool,
    ) -> Option<bool> {
        if !neg_cids.is_empty() && (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0 {
            return None;
        }
        if pos_cids.is_empty() {
            if saw_rev_gen {
                return Some(false);
            }
            if !neg_cids.is_empty() {
                return None;
            }
            let h = repo.head_oid.filter(|o| repo.object_exists_in_odb(o))?;
            pos_cids.push(self.lookup_oid(&h)?);
        }
        pos_cids.sort_unstable();
        pos_cids.dedup();
        (!first_parent || pos_cids.len() == 1).then_some(true)
    }

    pub fn filter_graph_walk(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
        spec: &FilterSpec<'_>,
        path_set: Option<&PathSet>,
    ) -> Option<(Vec<Oid20>, usize, Option<Oid20>, bool)> {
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

        if !self.normalize_pos_cids(repo, &mut pos_cids, &neg_cids, saw_rev_gen, first_parent)? {
            return Some((Vec::new(), 0, None, false));
        }

        let unint = if first_parent && neg_cids.is_empty() {
            Vec::new()
        } else {
            self.collect_ancestors_from(&neg_cids)?
        };
        let (mut walk_cids, mut saw_ts_tie) = (Vec::new(), false);
        if first_parent {
            let mut cur = pos_cids[0];
            for _ in 0..=self.num_commits {
                if !unint.is_empty() && bit_test(&unint, cur) {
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
                let pc = self.checked_cid(p0)?;
                if !neg_cids.is_empty() && self.graph_at(pc).2 > cts {
                    return None;
                }
                cur = pc;
            }
            if walk_cids.len() > self.num_commits {
                return None;
            }
        } else {
            let (mut seen, mut heap) =
                (vec![0u64; self.num_commits.div_ceil(64)], BinaryHeap::new());
            for &tc in &pos_cids {
                if !bit_test(&unint, tc) && bit_set(&mut seen, tc) {
                    heap.push((self.graph_at(tc).2, tc));
                }
            }
            while let Some((ts, cid)) = heap.pop() {
                saw_ts_tie |= heap.peek().is_some_and(|&(next_ts, _)| next_ts == ts);
                walk_cids.push(cid);
                let (p0, p1, cts) = self.graph_at(cid);
                if (p0 & PARENT_UNINDEXED_BIT) != 0 || (p1 & PARENT_UNINDEXED_BIT) != 0 {
                    return None;
                }
                for p in [p0, p1] {
                    if p != NONE_CID {
                        let pc = self.checked_cid(p)?;
                        let pts = self.graph_at(pc).2;
                        if !neg_cids.is_empty() && pts > cts {
                            return None;
                        }
                        if !bit_test(&unint, pc) && bit_set(&mut seen, pc) {
                            heap.push((pts, pc));
                        }
                    }
                }
            }
        }

        let eff_include_merges = !no_merges && spec.include_merges;
        let had_commits = if no_merges {
            walk_cids.iter().any(|&c| (self.meta_at(c).2 & COMMIT_FLAG_MERGE) == 0)
        } else {
            !walk_cids.is_empty()
        };
        let probe = compile_probe(spec.needle);
        if follow
            && self.any_cid_may_follow_rename(
                repo,
                &walk_cids,
                path_set?,
                first_parent && !no_merges,
            )
        {
            return None;
        }
        if let Some(ps) = path_set {
            return self.filter_graph_walk_with_path(GraphPathWalkArgs {
                repo,
                ps,
                plan: spec.needle,
                probe: probe.as_ref(),
                walk_cids,
                pos_cids: &pos_cids,
                neg_cids: &neg_cids,
                unint: &unint,
                first_parent,
                reverse,
                no_merges,
                eff_include_merges,
                icase_regex: spec.icase_regex,
                follow,
                full_history,
                saw_ts_tie,
                had_commits,
            });
        }

        if saw_ts_tie {
            return None;
        }
        if reverse {
            walk_cids.reverse();
        }
        if walk_cids.len() >= 1_024 {
            self.advise_words_sequential();
        }
        let lead_h32 =
            self.meta_probe.as_ref().or(probe.as_ref()).and_then(CompiledProbe::lead_hash32);
        let (words, mut out, mut cand_words) = (self.words_slice(), Vec::new(), 0usize);
        for (step, &cid) in walk_cids.iter().enumerate() {
            if let Some(&fcid) = walk_cids.get(step + 8) {
                self.prefetch_words_for_cid(words, fcid, lead_h32);
            }
            if (!no_merges || (self.meta_at(cid).2 & COMMIT_FLAG_MERGE) == 0)
                && self.commit_matches(
                    cid,
                    words,
                    probe.as_ref(),
                    eff_include_merges,
                    spec.icase_regex,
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
                self.fallback_probe_for_walk(
                    &walk_cids,
                    no_merges,
                    spec.needle,
                    eff_include_merges,
                    spec.icase_regex,
                )
            })
            .flatten();
        Some((out, cand_words, fb_probe, had_commits))
    }

    pub fn resolve_rev_cid(&self, repo: &RepoContext, spec: &str) -> Option<usize> {
        let sb = spec.as_bytes();
        let split_pos = sb.iter().position(|&b| b == b'~' || b == b'^').unwrap_or(sb.len());
        let base_raw = (!spec[..split_pos].is_empty()).then_some(&spec[..split_pos])?;
        let (mut suffix, mut cid) = (&sb[split_pos..], self.resolve_base_ref_cid(repo, base_raw)?);
        let step_parent = |raw: u32| -> Option<usize> {
            ((raw & PARENT_UNINDEXED_BIT) == 0 && raw != NONE_CID).then(|| self.checked_cid(raw))?
        };
        while !suffix.is_empty() {
            match next_rev_hop(&mut suffix)? {
                (b'~', n) => {
                    for _ in 0..n {
                        cid = step_parent(self.graph_at(cid).0)?;
                    }
                }
                (_, 0) => {}
                (_, 1) => cid = step_parent(self.graph_at(cid).0)?,
                (_, 2) => cid = step_parent(self.graph_at(cid).1)?,
                _ => return None,
            }
        }
        (!self.has_corrupt_block()).then_some(cid)
    }

    fn resolve_base_ref_cid(&self, repo: &RepoContext, name: &str) -> Option<usize> {
        if name.is_empty() || name.contains("..") || name.contains('\\') {
            return None;
        }
        let odb = GitOdb::open_fast(&repo.common_git_dir)?;
        let raw_oid = if !repo.cfg.is_reftable
            && matches!(name, "HEAD" | "@")
            && !repo.has_ambiguous_head_ref()
        {
            repo.head_oid.filter(|&o| o != ZERO_OID)?
        } else {
            let hex_seed =
                if (4..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let found = odb.lookup_unique_prefix_oid(name.as_bytes()).ok()?;
                    if name.len() == 40 && found.is_none() {
                        return None;
                    }
                    found
                } else {
                    None
                };
            resolve_unique_dwim(repo, name, hex_seed, false)?
        };
        if !odb.object_exists_fast(&raw_oid) {
            return None;
        }
        if let Some(cid) = self.lookup_oid(&raw_oid) {
            return Some(cid);
        }
        let peeled = odb.peel_any_tag(&raw_oid)?;
        odb.object_exists_fast(&peeled).then(|| self.lookup_oid(&peeled)).flatten()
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
        let (probe, words) = (compile_probe(plan), self.words_slice());
        let (mut out, mut cand_words) = (Vec::new(), 0usize);
        for &oid in walked {
            if let Some(cid) = self.lookup_oid(&oid) {
                if self.commit_matches(cid, words, probe.as_ref(), include_merges, icase_regex) {
                    let (_, nw, fl) = self.meta_at(cid);
                    cand_words = cand_words.saturating_add(weighted_cand_words(nw, fl));
                    out.push(oid);
                }
            } else {
                cand_words = cand_words.saturating_add(64);
                out.push(oid);
            }
        }
        if self.has_corrupt_block() {
            (walked.to_vec(), self.bitset_words_len)
        } else {
            (out, cand_words)
        }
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
        let (mut parsed_no_merges, mut sym_pair) = (false, None::<(usize, usize)>);
        for arg in walk_args {
            let b = arg.as_encoded_bytes();
            match b {
                b"--no-merges" => parsed_no_merges = true,
                b"--reverse" => {}
                _ => {
                    if b.is_empty()
                        || b.starts_with(b"-")
                        || b.starts_with(b":")
                        || b.starts_with(b"^")
                        || b.windows(2).any(|w| matches!(w, b"^!" | b"^-" | b"@{" | b"^{"))
                        || (!had_dashdash && repo.work_base.join(arg).symlink_metadata().is_ok())
                        || sym_pair.is_some()
                    {
                        return None;
                    }
                    let (lhs, rhs) = std::str::from_utf8(b).ok()?.split_once("...")?;
                    sym_pair = Some(self.resolve_range_pair(repo, lhs, rhs)?);
                }
            }
        }
        let (l_cid, r_cid) = sym_pair?;
        let (left_only, right_only, _) = self.symdiff_and_bases_cids(l_cid, r_cid)?;
        Some((left_only, right_only, self.exclude_merges || parsed_no_merges))
    }

    pub fn count_left_right_graph_walk(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<(usize, usize)> {
        if (self.repo_flags & REPO_FLAG_CLOCK_SKEW) != 0
            || walk_args.iter().any(|a| a.as_encoded_bytes() == b"--first-parent")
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
        match sym_count {
            0 => Some((0, self.count_graph_walk(repo, walk_args, had_dashdash)?)),
            1 => {
                let (l, r, nm) = self.try_single_symdiff_cids(repo, walk_args, had_dashdash)?;
                let pair = (self.count_cids_filtered(&l, nm), self.count_cids_filtered(&r, nm));
                (!self.has_corrupt_block()).then_some(pair)
            }
            _ => None,
        }
    }

    pub fn count_graph_walk(
        &self,
        repo: &RepoContext,
        walk_args: &[OsString],
        had_dashdash: bool,
    ) -> Option<usize> {
        if let Some((l, r, nm)) = self.try_single_symdiff_cids(repo, walk_args, had_dashdash) {
            let cnt = self.count_cids_filtered(&l, nm) + self.count_cids_filtered(&r, nm);
            return (!self.has_corrupt_block()).then_some(cnt);
        }
        let ParsedGraphWalkRevs {
            mut pos_cids,
            neg_cids,
            first_parent,
            no_merges: parsed_no_merges,
            saw_rev_gen,
            ..
        } = self.parse_graph_walk_revs(repo, walk_args, had_dashdash)?;
        let no_merges = self.exclude_merges || parsed_no_merges;
        if !self.normalize_pos_cids(repo, &mut pos_cids, &neg_cids, saw_rev_gen, first_parent)? {
            return (!self.has_corrupt_block()).then_some(0);
        }
        if !first_parent
            && pos_cids.len() == 1
            && neg_cids.len() == 1
            && let Some((_, right_only, _)) = self.symdiff_and_bases_cids(neg_cids[0], pos_cids[0])
        {
            let cnt = self.count_cids_filtered(&right_only, no_merges);
            return (!self.has_corrupt_block()).then_some(cnt);
        }
        let unint = self.collect_ancestors_from(&neg_cids)?;
        let (mut seen, mut stack, mut count) =
            (vec![0u64; self.num_commits.div_ceil(64)], Vec::new(), 0usize);
        for &pc in &pos_cids {
            if !bit_test(&unint, pc) && bit_set(&mut seen, pc) {
                stack.push(pc);
            }
        }
        while let Some(c) = stack.pop() {
            let is_m = (self.meta_at(c).2 & COMMIT_FLAG_MERGE) != 0;
            if (!no_merges || !is_m)
                && (!self.only_merges || is_m)
                && self.commit_within_ts_bounds(c)
            {
                count += 1;
            }
            let (p0, p1, cts) = self.graph_at(c);
            if (p0 & PARENT_UNINDEXED_BIT) != 0
                || (!first_parent && (p1 & PARENT_UNINDEXED_BIT) != 0)
            {
                return None;
            }
            let ps = [p0, p1];
            for &p in if first_parent { &ps[..1] } else { &ps[..] } {
                if p != NONE_CID {
                    let pc = self.checked_cid(p)?;
                    if !neg_cids.is_empty() && self.graph_at(pc).2 > cts {
                        return None;
                    }
                    if !bit_test(&unint, pc) && bit_set(&mut seen, pc) {
                        stack.push(pc);
                    }
                }
            }
        }
        (!self.has_corrupt_block()).then_some(count)
    }
}
