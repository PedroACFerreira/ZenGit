//! Accelerated `git log`, `git rev-list`, and `git shortlog` query planner & execution engine:
//! `ZGITIDX1` candidate filtering, zero-hit setup/rename-warn caches, and streaming dispatch.

mod zero_hit;

use std::{
    env,
    ffi::OsString,
    io::IsTerminal,
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{
    cli::LogPlan,
    guard::{
        self, arm_process_orphan_guard, direct_exec_git, run_git_supervised,
        scrub_internal_zgit_env,
    },
    index::{
        self, MappedIndex, PathSet, PathWalkResult, QueryPolicy, RepoContext, ensure_oids_indexed,
        load_or_update_index, open_pending_head_window,
    },
    needle::{
        MetaPatternMode, NeedlePlan, PickaxeKind, compile_diff_filter_plan, compile_meta_group_ext,
        compile_needle, conjunct_needle_plans,
    },
    odb::{self, FileChange, GitOdb, Oid20, TreeDiffOutcome},
    plumbing::{any_git_trace_enabled, flag_in, has_any_prefix, rev_may_name_a_file},
    regex_valid::is_valid_posix_ere,
    render::{
        parallel_render_separator, parallel_verify_candidates, run_stage1_walk, stdout_is_fifo,
        stream_render, verify_chunk_with_git,
    },
    sys::cached_parallelism,
    tools::report_executed_route,
};

use zero_hit::{render_tail, split_warns, strip_meta_walk_args, try_rev_list_count};

#[derive(Clone, Copy)]
pub(crate) struct FilterSpec<'a> {
    pub(crate) needle: &'a NeedlePlan,
    pub(crate) include_merges: bool,
    pub(crate) icase_regex: bool,
    pub(crate) follow: bool,
}

impl FilterSpec<'_> {
    fn hit_pm(&self, e: LogEnv<'_>, m: &MappedIndex) -> Option<u32> {
        let (n, im, ic) = (self.needle, self.include_merges, self.icase_regex);
        m.estimate_head_hit_permille(e.repo, &e.head_oid, n, im, ic)
    }
}

#[derive(Clone, Copy)]
pub(super) struct LogEnv<'a> {
    pub(super) git_bin: &'a Path,
    pub(super) raw_args: &'a [OsString],
    pub(super) repo: &'a RepoContext,
    pub(super) head_oid: Oid20,
    pub(super) plan: &'a LogPlan,
}

impl LogEnv<'_> {
    #[inline]
    fn pass(self, route: &'static str) -> i32 {
        passthrough(self.git_bin, self.raw_args, route)
    }

    fn pass_direct(self, route: &'static str, tiny_ok: bool) -> i32 {
        report_executed_route(route);
        if tiny_ok
            && !std::io::stdout().is_terminal()
            && !guard::is_already_orphaned()
            && env::var_os("ZGIT_PIPE_STALL_SECS").is_none()
            && env::var_os("ZGIT_ORPHAN_STALL_SECS").is_none()
            && !any_git_trace_enabled()
        {
            direct_exec_git(self.git_bin, self.raw_args, None);
        }
        run_git_supervised(self.git_bin, self.raw_args, None)
    }
}

#[derive(Default)]
pub(super) struct WalkOutcome {
    pub(super) candidates: Vec<Oid20>,
    pub(super) fallback_probe_oid: Option<Oid20>,
    pub(super) walk_had_commits: bool,
    pub(super) cand_words: usize,
    pub(super) total_words: usize,
    pub(super) pruned_by_index: bool,
    pub(super) repo_flags: u32,
    pub(super) stage1_walk_ran: bool,
    pub(super) warn_only_oids: Vec<Oid20>,
    pub(super) all_rename_warn_oids: Vec<Oid20>,
    pub(super) any_real_rename_heavy: bool,
    pub(super) split_warn: Option<Vec<u8>>,
}

impl WalkOutcome {
    fn indexed(
        cands: Vec<Oid20>,
        fb: Option<Oid20>,
        had: bool,
        cw: usize,
        m: &MappedIndex,
    ) -> Self {
        Self {
            candidates: cands,
            fallback_probe_oid: fb,
            walk_had_commits: had,
            cand_words: cw,
            total_words: m.total_words(),
            pruned_by_index: true,
            repo_flags: m.repo_flags,
            ..Self::default()
        }
    }
}

#[inline]
fn passthrough(git_bin: &Path, raw_args: &[OsString], route: &'static str) -> i32 {
    report_executed_route(route);
    run_git_supervised(git_bin, raw_args, None)
}

fn build_qp<'a>(e: LogEnv<'a>, mp: &'a NeedlePlan, ic: bool, small_rl: bool) -> QueryPolicy<'a> {
    let p = e.plan;
    let copy_det = p.cli_copy_count > 0 || (!p.explicit_no_renames && e.repo.cfg.renames_copies);
    QueryPolicy {
        explicit_no_renames: p.explicit_no_renames,
        custom_rename_limit: small_rl,
        copy_detection: copy_det,
        meta_plan: Some(mp),
        meta_icase: ic,
        exclude_merges: p.no_merges,
        only_merges: p.only_merges,
        min_commit_ts: p.min_commit_ts,
        max_commit_ts: p.max_commit_ts,
    }
}

fn try_stream(e: LogEnv<'_>, c: &[Oid20], o: (usize, [bool; 2]), w: Option<&[u8]>) -> Option<i32> {
    let fmt = parallel_render_separator(e.plan, e.repo, c.len(), o.1[0], o.1[1]).ok()?;
    let code = stream_render(e.git_bin, e.plan, c, fmt, o, w)?;
    report_executed_route("accelerated-log (parallel-render)");
    Some(code)
}

fn try_par_unindexed(
    e: LogEnv<'_>,
    mp: &NeedlePlan,
    [m_ic, inc_m, ic_re]: [bool; 3],
) -> Option<i32> {
    let (p, repo) = (e.plan, e.repo);
    let plain = p.is_log() && p.has_pickaxe && p.is_plain_head_walk && !p.reverse && !p.follow;
    let unlim = p.pathspecs.is_empty() && p.max_count.is_none() && p.skip_count.is_none();
    let clean = p.in_memory_skip() == 0 && !p.has_active_diff_filter();
    let rl_ok =
        matches!(p.cli_rename_limit.or(repo.cfg.rename_limit), None | Some(Ok(..=0 | 400..)));
    let env_ok = !repo.has_ambiguous_head_ref() && !any_git_trace_enabled();
    if !plain || !unlim || !clean || !rl_ok || !env_ok || std::io::stdout().is_terminal() {
        return None;
    }
    let cpus = cached_parallelism().filter(|&n| n >= 2)?;
    let m = repo.open_warm_index().filter(|m| m.num_commits() >= 1_500)?;
    let rf = m.repo_flags;
    let tc_need = repo.cfg.has_astextplain_textconv && !p.explicit_no_textconv;
    let tc_blk = tc_need && (rf & index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) != 0;
    let gl_blk =
        (rf & index::REPO_FLAG_HAS_GITLINKS) != 0 && repo.has_missing_dircache_gitattributes();
    let sk_blk = p.has_since_bound && (rf & index::REPO_FLAG_CLOCK_SKEW) != 0;
    if (rf & index::REPO_FLAG_WARN_GITATTR) != 0
        || repo.has_warn_worktree_gitattributes()
        || gl_blk
        || tc_blk
        || sk_blk
    {
        return None;
    }
    let s = FilterSpec {
        needle: &NeedlePlan::Unindexed,
        include_merges: inc_m,
        icase_regex: ic_re,
        follow: false,
    };
    let wo = head_wo(e, &m.with_query_policy(build_qp(e, mp, m_ic, false)), &e.head_oid, &s)?;
    (wo.candidates.len() >= 1_024).then_some(())?;
    let w = (wo.candidates.len() / 256).clamp(2, cpus.min(8));
    try_stream(e, &wo.candidates, (w, [false, stdout_is_fifo()]), None)
}

fn head_wo(e: LogEnv<'_>, m: &MappedIndex, h: &Oid20, s: &FilterSpec<'_>) -> Option<WalkOutcome> {
    let fw = m.filter_cached_head_walk(e.repo, h, s.needle, s.include_merges, s.icase_regex)?;
    let mut wo = WalkOutcome::indexed(fw.candidates, fw.fallback_probe, true, fw.cand_words, m);
    wo.warn_only_oids = fw.warn_only_oids;
    wo.all_rename_warn_oids = fw.all_rename_warn_oids;
    wo.any_real_rename_heavy = fw.any_real_rename_heavy;
    Some(wo)
}

fn execute_indexed_walk(
    e: LogEnv<'_>,
    idx_src: Result<Option<MappedIndex>, (Vec<Oid20>, Oid20, MappedIndex)>,
    qp: QueryPolicy<'_>,
    spec: &FilterSpec<'_>,
    follow_dag: &NeedlePlan,
    (ps, rps): (Option<&PathSet>, Option<&PathSet>),
    fl: [bool; 6],
) -> Result<(WalkOutcome, bool), &'static str> {
    let [has_content, meta_all_idx, meta_has_idx, has_dash_c, repo_has_bdat, strip_skip] = fl;
    let plan = e.plan;
    let skew_ok = |m: &MappedIndex| {
        !plan.has_since_bound || (m.repo_flags & index::REPO_FLAG_CLOCK_SKEW) == 0
    };
    let rebuild = |force: bool| {
        load_or_update_index(e.git_bin, e.repo, &plan.global_args, force)
            .map(|m| m.with_query_policy(qp))
    };
    let stage1 = |m: Option<MappedIndex>, cw: bool| -> Result<(WalkOutcome, bool), &'static str> {
        let healed = match m {
            Some(m) if !m.has_corrupt_block() && (!cw || m.verify_words()) => Some(m),
            Some(m) => {
                drop(m);
                rebuild(true)
            }
            None => None,
        };
        Ok((walk_filter(e, healed, spec).ok_or("guarded-passthrough")?, false))
    };

    let mapped_opt = match idx_src {
        Ok(m) => m,
        Err((mut tip_oids, base_head, bm)) => {
            if skew_ok(&bm)
                && let Some(mut wo) = head_wo(e, &bm, &base_head, spec)
            {
                let tw = tip_oids.len() * 64;
                tip_oids.extend(wo.candidates);
                if !tip_oids.is_empty() {
                    wo.fallback_probe_oid = None;
                }
                wo.candidates = tip_oids;
                (wo.cand_words, wo.total_words) =
                    (wo.cand_words.saturating_add(tw), wo.total_words.saturating_add(tw));
                wo.warn_only_oids.clear();
                wo.all_rename_warn_oids.clear();
                wo.any_real_rename_heavy = true;
                return Ok((wo, false));
            }
            return Ok((walk_filter(e, rebuild(false), spec).ok_or("guarded-passthrough")?, false));
        }
    };

    let clean_head = !has_dash_c && !e.repo.has_ambiguous_head_ref();
    match mapped_opt {
        Some(m) if plan.is_plain_head_walk && has_content && clean_head && skew_ok(&m) => {
            head_wo(e, &m, &e.head_oid, spec)
                .map_or_else(|| stage1(Some(m), false), |wo| Ok((wo, false)))
        }
        Some(m) if ps.is_some() && skew_ok(&m) => {
            let bdat = repo_has_bdat;
            match m.filter_cached_path_head_walk(e.repo, &e.head_oid, spec, ps.unwrap(), bdat) {
                PathWalkResult::Filtered(mut filtered, cw, probe) => {
                    if plan.reverse {
                        filtered.reverse();
                    }
                    Ok((WalkOutcome::indexed(filtered, probe, true, cw, &m), false))
                }
                PathWalkResult::PreferNativeBdat => Err("guarded-passthrough (native-bdat)"),
                PathWalkResult::FallbackStage1 if !has_content => Err("guarded-passthrough"),
                PathWalkResult::FallbackStage1 if plan.follow => {
                    // Zero whole-DAG content hits across `HEAD` proves `--follow` is empty even across merge path switches.
                    let dag_s = FilterSpec { needle: follow_dag, ..*spec };
                    let ok =
                        clean_head && skew_ok(&m) && !matches!(follow_dag, NeedlePlan::Unindexed);
                    match ok.then(|| head_wo(e, &m, &e.head_oid, &dag_s)).flatten() {
                        Some(wo) if wo.candidates.is_empty() && wo.warn_only_oids.is_empty() => {
                            Ok((wo, false))
                        }
                        _ => Err("guarded-passthrough"),
                    }
                }
                PathWalkResult::FallbackStage1 => stage1(Some(m), true),
            }
        }
        Some(m) if ps.is_none() && clean_head && skew_ok(&m) => {
            let ps_ok =
                (plan.pathspecs.is_empty() || rps.is_some()) && (has_content || rps.is_some());
            let m_ok =
                !plan.has_meta_patterns() || meta_all_idx || plan.has_pickaxe || meta_has_idx;
            let gw = (ps_ok && m_ok).then(|| strip_meta_walk_args(&plan.walk_args, strip_skip));
            match gw.and_then(|g| m.filter_graph_walk(e.repo, &g, plan.had_dashdash, spec, rps)) {
                Some((f, cw, pb, had)) => Ok((WalkOutcome::indexed(f, pb, had, cw, &m), true)),
                None if !has_content || plan.follow => Err("guarded-passthrough"),
                None => stage1(Some(m), false),
            }
        }
        other if !has_content || plan.follow => {
            drop(other);
            Err("guarded-passthrough")
        }
        other => stage1(other, false),
    }
}

fn git_at_least_2_35(git_bin: &Path) -> bool {
    static CACHE: std::sync::OnceLock<(std::path::PathBuf, bool)> = std::sync::OnceLock::new();
    let probe = |bin: &Path| {
        let mut cmd = Command::new(bin);
        scrub_internal_zgit_env(&mut cmd);
        let Ok(out) = cmd.arg("--version").stdin(Stdio::null()).output() else {
            return false;
        };
        let Ok(s) = std::str::from_utf8(&out.stdout) else {
            return false;
        };
        let Some(rest) = s.trim().strip_prefix("git version ") else {
            return false;
        };
        let mut nums = rest.split('.').map(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u32>().ok()
        });
        matches!((nums.next().flatten(), nums.next().flatten()), (Some(maj), Some(min)) if (maj, min) >= (2, 35))
    };
    let (cached_bin, cached_ok) = CACHE.get_or_init(|| (git_bin.to_path_buf(), probe(git_bin)));
    if cached_bin == git_bin { *cached_ok } else { probe(git_bin) }
}

fn compile_meta(
    plan: &LogPlan,
    repo: &RepoContext,
    eff_mode: u8,
    git_bin: &Path,
) -> (NeedlePlan, bool, bool) {
    let mode = match eff_mode {
        2 => MetaPatternMode::Ere,
        3 => MetaPatternMode::Fixed,
        4 => MetaPatternMode::Pcre,
        _ => MetaPatternMode::Bre,
    };
    let base_ic = plan.ignore_case || (plan.is_log() && repo.cfg.grep_icase);
    if !plan.has_meta_patterns() || repo.cfg.custom_log_encoding {
        return (NeedlePlan::Unindexed, !plan.has_meta_patterns(), base_ic);
    }
    let notes_ok = !plan.is_log()
        || plan.explicit_no_notes
        || (!repo.cfg.has_notes_cfg && !repo.has_any_notes_ref());
    let mm_ok = !plan.is_log()
        || plan.explicit_no_mailmap
        || (repo.cfg.log_mailmap_off && !plan.explicit_use_mailmap)
        || (!repo.cfg.has_mailmap_cfg && !repo.has_mailmap_file());
    let inv_hdr_ok = !plan.invert_grep
        || (plan.author_patterns.is_empty() && plan.committer_patterns.is_empty())
        || git_at_least_2_35(git_bin);
    let (mut meta_icase, mut parts, mut all_ok) = (base_ic, Vec::new(), true);
    for (pats, safe, all_m) in [
        (&plan.grep_patterns, !plan.invert_grep && notes_ok, plan.all_match),
        (&plan.author_patterns, inv_hdr_ok && mm_ok, false),
        (&plan.committer_patterns, inv_hdr_ok && mm_ok, false),
    ] {
        if !pats.is_empty() {
            if safe {
                let (gp, saw_ic) = compile_meta_group_ext(pats, mode, base_ic, all_m);
                meta_icase |= saw_ic;
                all_ok &= !matches!(gp, NeedlePlan::Unindexed);
                parts.push(gp);
            } else {
                all_ok = false;
            }
        }
    }
    let combined = parts.into_iter().reduce(conjunct_needle_plans).unwrap_or(NeedlePlan::Unindexed);
    (combined.clone(), all_ok && !matches!(combined, NeedlePlan::Unindexed), meta_icase)
}

fn has_diff_render_flags(render_args: &[OsString]) -> bool {
    const DIFF_FLAGS: &str = "-p -u --patch -c --cc -m --remerge-diff --stat --numstat --shortstat \
        --raw --dirstat --summary --compact-summary --name-only --name-status --word-diff";
    render_args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        flag_in(b, DIFF_FLAGS)
            || has_any_prefix(b, "-U --unified --diff-merges --stat= --dirstat= --word-diff=")
    })
}

fn small_max_pass(
    e: LogEnv<'_>,
    warm: Option<&MappedIndex>,
    s: &FilterSpec<'_>,
    ps: Option<&PathSet>,
    fl: [bool; 4],
) -> Option<(&'static str, bool)> {
    let (p, [no_pend, has_c, all_i, has_d]) = (e.plan, fl);
    let n = (!p.reverse).then_some(p.max_count).flatten()?.saturating_add(p.in_memory_skip());
    (n <= 512).then_some(())?;
    let meta_only = !p.has_pickaxe && !p.has_active_diff_filter() && ps.is_none();
    let path_small = !has_c
        && ps.is_some()
        && !p.follow
        && n <= 64
        && warm.is_some_and(|m| m.num_commits() >= 1_024);
    let win = match () {
        _ if meta_only => n.saturating_mul(48).clamp(128, 1536),
        _ if path_small && n <= 5 => n.saturating_mul(32).clamp(64, 384),
        _ if path_small => n.saturating_mul(8).clamp(64, 1024),
        _ if n <= 16 => n.saturating_mul(48).clamp(96, 512),
        _ => n.saturating_mul(3).clamp(64, 768),
    };
    let need =
        if meta_only || path_small || n <= 16 { n } else { (n.saturating_mul(3) / 4).max(1) };
    match warm {
        None if no_pend && n <= 8 => {
            index::maybe_spawn_background_autowarm(e.git_bin, e.repo);
            Some(("guarded-passthrough (small-n)", false))
        }
        Some(m) => {
            let early = (has_c || path_small)
                && all_i
                && m.has_early_head_hits(e.repo, &e.head_oid, s, ps, win, need);
            let dense =
                ps.is_none() && all_i && n <= 64 && s.hit_pm(e, m).is_some_and(|pm| pm >= 200);
            ((n <= 8 && m.num_commits() <= 384) || early || dense)
                .then_some(("guarded-passthrough (dense-head-n)", (n <= 8 || path_small) && !has_d))
        }
        None => None,
    }
}

/// Whether `oid` certainly does (`Some(true)`) or does not (`Some(false)`) change one of `paths`
/// against its only parent. `None` (merge, gitlink, mode-only noise, unreadable) leaves it to Git.
fn changes_paths(odb: &GitOdb, oid: &Oid20, paths: &[(Vec<u8>, bool)]) -> Option<bool> {
    let (meta, parent) = odb.read_commit_full(oid)?;
    if meta.p1.is_some() || meta.extra_parents || (meta.p0.is_some() && parent.is_none()) {
        return None;
    }
    let mut changes = Vec::new();
    let outcome = odb.diff_trees_with_paths_filtered(
        parent.as_ref(),
        Some(&meta.tree),
        8192,
        Some(paths),
        &mut changes,
    );
    (outcome == TreeDiffOutcome::Ok).then_some(())?;
    let mut unsure = false;
    for pc in &changes {
        let (gitlink, certain) = match pc.change {
            FileChange::Added { mode, .. } | FileChange::Deleted { mode, .. } => {
                (odb::is_gitlink_mode(mode), true)
            }
            FileChange::Modified { old_mode, new_mode, old_oid, new_oid } => (
                odb::is_gitlink_mode(old_mode) || odb::is_gitlink_mode(new_mode),
                old_oid != new_oid || (old_mode ^ new_mode) & 0o170100 != 0,
            ),
        };
        let matched = paths.iter().any(|(p, dir_only)| {
            (pc.path.starts_with(p) && pc.path.get(p.len()) == Some(&b'/'))
                || (pc.path == *p && (!*dir_only || gitlink))
        });
        if matched && certain && !gitlink {
            return Some(true);
        }
        unsure |= matched;
    }
    (!unsure).then_some(false)
}

/// Drops path-Bloom false positives in-process and stops at the `need`-th certain hit, so
/// `log -n K -- <path>` does not make Git parse thousands of `--stdin` commits before printing `K`.
/// Unsure commits are kept without counting; `None` leaves the candidates untouched.
fn cap_path_candidates(e: LogEnv<'_>, c: &[Oid20], need: usize) -> Option<Vec<Oid20>> {
    let p = e.plan;
    // Any other filter Git applies while rendering could reject a commit counted as a hit here.
    if p.pathspecs.is_empty()
        || p.has_pickaxe
        || p.has_active_diff_filter()
        || p.has_meta_patterns()
        || p.has_since_bound
        || p.has_until_bound
        || p.has_ignore_diff_flags
        || p.only_merges
        || p.follow
        || p.is_shortlog()
        || e.repo.cfg.index_off
    {
        return None;
    }
    let paths = PathSet::compile(p, e.repo)?.exact_repo_paths()?;
    let odb = GitOdb::open_fast(&e.repo.common_git_dir)?;
    let (mut kept, mut hits) = (Vec::new(), 0usize);
    for (i, oid) in c.iter().enumerate() {
        if hits == need {
            break;
        }
        if i == 4096 {
            return None;
        }
        let change = changes_paths(&odb, oid, &paths);
        if change != Some(false) {
            kept.push(*oid);
            hits += usize::from(change.is_some());
        }
    }
    (!kept.is_empty()).then_some(kept)
}

fn trim_max(e: LogEnv<'_>, c: Vec<Oid20>, w: usize, sk: &mut usize) -> Option<(Vec<Oid20>, bool)> {
    if c.is_empty() {
        return Some((Vec::new(), true));
    }
    let Some(n) =
        (!e.plan.reverse && !any_git_trace_enabled()).then_some(e.plan.max_count).flatten()
    else {
        return Some((c, false));
    };
    let need = n.saturating_add(*sk);
    let capped = (n <= 32 && need < c.len()).then(|| cap_path_candidates(e, &c, need)).flatten();
    let c = capped.unwrap_or(c);
    let cap = if w < 2 && *sk == 0 && !e.plan.is_shortlog() {
        need.saturating_mul(64).clamp(2048, 8192)
    } else {
        need.saturating_mul(4).clamp(64, 384)
    };
    if c.len() <= cap {
        return Some((c, false));
    }
    let (fail, head) = (AtomicBool::new(false), &c[..c.len().min(32)]);
    let mut exact = verify_chunk_with_git(e.git_bin, e.plan, head, &fail);
    if exact.len() < need {
        let rest = &c[head.len()..];
        exact.extend(parallel_verify_candidates(
            e.git_bin,
            e.plan,
            rest,
            Some(need - exact.len()),
            &fail,
        ));
    }
    if fail.load(Ordering::Relaxed) {
        return None;
    }
    exact.truncate(need);
    if *sk > 0 {
        exact = exact.get(*sk..(*sk + n).min(exact.len())).unwrap_or_default().to_vec();
        *sk = 0;
    }
    Some((exact, true))
}

pub(crate) fn execute_accelerated_log(git_bin: &Path, raw: &[OsString], mut plan: LogPlan) -> i32 {
    if plan.max_count == Some(0) {
        return passthrough(git_bin, raw, "guarded-passthrough (max-count=0)");
    }
    let gd_ov = plan.git_dir_override.as_ref();
    let Some(repo) =
        RepoContext::resolve(git_bin, &plan.global_args, &plan.cwd_override, gd_ov, &plan.cli_cfg)
    else {
        return passthrough(git_bin, raw, "guarded-passthrough");
    };
    let Some(head_oid) = repo.head_oid else {
        return passthrough(git_bin, raw, "guarded-passthrough");
    };
    if repo.cfg.passthrough_only
        || repo.cfg.has_unsafe_pretty
        || (plan.has_grep && repo.cfg.has_format_pretty)
        || env::var_os("GIT_ATTR_SOURCE").is_some()
        || env::var_os("GIT_FLUSH").is_some()
        || (!plan.had_dashdash
            && plan.positional_revs.iter().any(|r| rev_may_name_a_file(&repo.work_base, r)))
    {
        return passthrough(git_bin, raw, "guarded-passthrough (config-gate)");
    }
    arm_process_orphan_guard();

    let no_line_blk = !plan.needle.contains(&b'\n')
        && !plan.has_ignore_diff_flags
        && !plan.has_active_diff_filter();
    let allow_line = plan.pickaxe_kind != PickaxeKind::GrepG && no_line_blk;
    // `diffcore-pickaxe.c` always compiles regex pickaxe as POSIX ERE regardless of `-P` / `grep.patternType`.
    let base_needle = if plan.has_pickaxe {
        compile_needle(&plan.needle, plan.pickaxe_kind, plan.ignore_case, allow_line)
    } else {
        NeedlePlan::Unindexed
    };
    let (meta_plan, meta_all_indexed, meta_icase) =
        compile_meta(&plan, &repo, plan.effective_grep_mode(&repo.cfg), git_bin);

    let copies_blocks = plan.cli_copy_count >= 2
        || (plan.cli_copy_count >= 1 && (repo.cfg.renames_copies || plan.has_reverse_diff))
        || (plan.has_reverse_diff && repo.cfg.renames_copies);
    let textconv_blocks = plan.has_pickaxe
        && !plan.explicit_no_textconv
        && (repo.cfg.has_textconv_driver || repo.has_live_astextplain_attr());
    let has_first_parent = plan.walk_args.iter().any(|a| a.as_encoded_bytes() == b"--first-parent");
    let config_merge = repo.cfg.config_merge_diff && !plan.explicit_no_diff_merges;
    let include_merges = match () {
        _ if plan.no_merges || plan.follow => false,
        _ if plan.has_pickaxe || plan.has_active_diff_filter() => {
            plan.has_merge_diff || config_merge || has_first_parent
        }
        _ => true,
    };
    let (icase_regex, has_dash_c) = (
        plan.ignore_case && plan.pickaxe_kind.is_regex(),
        plan.global_args.iter().any(|a| a.as_encoded_bytes() == b"-c"),
    );

    let all_meta_pats =
        || plan.grep_patterns.iter().chain(&plan.author_patterns).chain(&plan.committer_patterns);
    let non_ascii = (plan.has_pickaxe && !plan.needle.is_ascii())
        || all_meta_pats().any(|p| !p.is_ascii())
        || plan.pathspecs.iter().any(|p| !p.as_encoded_bytes().is_ascii());
    let precompose_blocks = repo.cfg.effective_precompose_unicode() && non_ascii;
    let bad_re = (!plan.needle.is_ascii() && plan.needle.contains(&b'['))
        || !is_valid_posix_ere(&plan.needle, plan.ignore_case);
    let invalid_pickaxe = plan.has_pickaxe
        && (plan.needle.is_empty()
            || plan.needle.contains(&0)
            || (plan.pickaxe_kind.is_regex() && bad_re));
    let repo_has_bdat = !plan.pathspecs.is_empty() && repo.has_commit_graph_changed_paths();
    let idx_cfg_ok =
        !plan.force_index_off && !repo.cfg.index_off && !copies_blocks && !textconv_blocks;
    let index_allowed = idx_cfg_ok
        && !precompose_blocks
        && !invalid_pickaxe
        && !all_meta_pats().any(|p| p.contains(&0));
    let can_compile_ps = index_allowed
        && !plan.has_merge_diff
        && !config_merge
        && !plan.pathspecs.is_empty()
        && !has_dash_c
        && !repo.has_ambiguous_head_ref();
    let compiled_ps = can_compile_ps.then(|| PathSet::compile(&plan, &repo)).flatten();
    let df_exact_paths = (!plan.has_full_diff)
        .then(|| compiled_ps.as_ref().and_then(PathSet::exact_repo_paths))
        .flatten();
    let follow_whole_dag_plan = if plan.follow {
        conjunct_needle_plans(
            base_needle.clone(),
            compile_diff_filter_plan(plan.diff_filter_mask, plan.has_reverse_diff, None),
        )
    } else {
        NeedlePlan::Unindexed
    };
    let diff_filter_plan = compile_diff_filter_plan(
        plan.diff_filter_mask,
        plan.has_reverse_diff,
        df_exact_paths.as_deref(),
    );
    let diff_filter_all_indexed =
        !plan.has_active_diff_filter() || !matches!(diff_filter_plan, NeedlePlan::Unindexed);
    let needle_plan = conjunct_needle_plans(base_needle, diff_filter_plan);
    let ts_idx = (!plan.has_since_bound || plan.min_commit_ts.is_some())
        && (!plan.has_until_bound || plan.max_commit_ts.is_some());
    let all_predicates_indexed = meta_all_indexed && diff_filter_all_indexed && ts_idx;

    let compiled_ps_ok = compiled_ps.is_some();
    let path_set =
        (!has_first_parent && plan.is_plain_head_revs).then(|| compiled_ps.clone()).flatten();
    let range_path_set = path_set.is_none().then_some(compiled_ps).flatten();
    let has_ts = plan.min_commit_ts.is_some() || plan.max_commit_ts.is_some();
    let has_content_filter = !matches!(needle_plan, NeedlePlan::Unindexed)
        || !matches!(meta_plan, NeedlePlan::Unindexed)
        || plan.only_merges
        || has_ts;
    let e = LogEnv { git_bin, raw_args: raw, repo: &repo, head_oid, plan: &plan };
    if plan.follow
        && !path_set
            .as_ref()
            .or(range_path_set.as_ref())
            .and_then(PathSet::exact_repo_paths)
            .is_some_and(|v| v.len() == 1 && !v[0].1)
    {
        return e.pass("guarded-passthrough (follow)");
    }
    if plan.is_rev_list_count()
        && index_allowed
        && matches!(needle_plan, NeedlePlan::Unindexed)
        && !has_dash_c
        && let Some(code) = try_rev_list_count(e, has_first_parent)
    {
        return code;
    }

    let any_ps = path_set.is_some() || range_path_set.is_some();
    let use_index = index_allowed
        && (has_content_filter
            || (plan.min_commit_ts.is_some() && any_ps)
            || (plan.follow && any_ps)
            || (any_ps && !repo_has_bdat));
    let spec =
        FilterSpec { needle: &needle_plan, include_merges, icase_regex, follow: plan.follow };
    let has_diff_render = has_diff_render_flags(&plan.render_args);
    let tiny_bounded_out =
        !plan.reverse && !has_diff_render && plan.max_count.is_some_and(|n| n <= 8);

    if plan.is_rev_list_left_right() {
        return e.pass_direct("guarded-passthrough", tiny_bounded_out);
    }
    if !use_index {
        if index_allowed
            && matches!(needle_plan, NeedlePlan::Unindexed)
            && !has_dash_c
            && let Some(code) =
                try_par_unindexed(e, &meta_plan, [meta_icase, include_merges, icase_regex])
        {
            return code;
        }
        if index_allowed && (repo_has_bdat || plan.has_pickaxe) {
            index::maybe_spawn_background_autowarm(git_bin, &repo);
        }
        let r = if repo_has_bdat {
            "guarded-passthrough (native-bdat)"
        } else {
            "guarded-passthrough (unindexed)"
        };
        return e.pass_direct(r, tiny_bounded_out && repo_has_bdat);
    }

    let eff_rl = plan.cli_rename_limit.or(repo.cfg.rename_limit);
    let small_rl = matches!(eff_rl, Some(Ok(1..=399)));
    let rl_conflict =
        plan.in_memory_skip() > 0 || plan.max_count.is_some() || plan.has_active_diff_filter();
    if matches!(eff_rl, Some(Err(()))) || (small_rl && rl_conflict) {
        return e.pass("guarded-passthrough");
    }
    let qp = build_qp(e, &meta_plan, meta_icase, small_rl);
    let in_mem_skip = plan.in_memory_skip();
    let raw_warm = repo.open_warm_index().map(|m| m.with_query_policy(qp));
    let has_usable_index = raw_warm.is_some() || repo.has_current_format_index();
    let plain_since = plan.has_since_bound && !plan.has_until_bound && !plan.has_pickaxe;
    let since_clean =
        !plan.has_active_diff_filter() && !plan.has_meta_patterns() && !plan.only_merges;
    let head_ts_ok = raw_warm.as_ref().is_none_or(|m| {
        plan.min_commit_ts
            .is_none_or(|t| m.head_commit_ts(&repo, &head_oid).is_some_and(|h| h >= t))
    });
    if plain_since && since_clean && plan.pathspecs.is_empty() && head_ts_ok {
        if raw_warm.is_none() {
            index::maybe_spawn_background_autowarm(git_bin, &repo);
        }
        return e.pass_direct("guarded-passthrough (since-head)", tiny_bounded_out);
    }

    let strip_skip = in_mem_skip > 0 || plan.skip_count == Some(0);
    let walk_only_head = || {
        strip_meta_walk_args(&plan.walk_args, strip_skip)
            .iter()
            .all(|a| a.as_encoded_bytes() == b"HEAD" || a.as_encoded_bytes().starts_with(b"-"))
    };
    let pend_ok = plan.is_plain_head_walk && !plan.reverse && has_content_filter && !has_dash_c;
    let can_use_pending = pend_ok && !repo.has_ambiguous_head_ref() && walk_only_head();
    let early_pending = (raw_warm.is_none() && can_use_pending)
        .then(|| open_pending_head_window(&repo, &head_oid))
        .flatten();
    if early_pending.as_ref().is_some_and(|(tips, _, _)| tips.len() >= 4) {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
    }

    let cold_since = raw_warm.is_none()
        && early_pending.is_none()
        && plan.has_since_bound
        && plan.min_commit_ts.is_some_and(|t| repo.odb_since_window_bounded(&head_oid, t, 256));
    let small_n =
        !plan.reverse && plan.max_count.is_some_and(|n| n.saturating_add(in_mem_skip) <= 128);
    let cold_small = !plan.has_pickaxe || !plan.pathspecs.is_empty() || small_n;
    if (!has_usable_index && cold_small) || cold_since {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        return e.pass("guarded-passthrough (cold-scoped)");
    }

    let sm_fl =
        [early_pending.is_none(), has_content_filter, all_predicates_indexed, has_diff_render];
    if let Some((route, direct_ok)) =
        small_max_pass(e, raw_warm.as_ref(), &spec, path_set.as_ref(), sm_fl)
    {
        return e.pass_direct(route, direct_ok);
    }

    let idx_src = match (raw_warm, early_pending) {
        (Some(m), _) => Ok(Some(m)),
        (None, Some((tips, base_oid, bm))) => Err((tips, base_oid, bm.with_query_policy(qp))),
        (None, None) => Ok(load_or_update_index(git_bin, &repo, &plan.global_args, false)
            .map(|m| m.with_query_policy(qp))),
    };
    let mapped_none = matches!(idx_src, Ok(None) | Err(_));
    if (!has_content_filter && mapped_none)
        || (plan.follow && (plan.only_merges || plan.has_reverse_diff || mapped_none))
    {
        let r = if plan.follow && (plan.only_merges || plan.has_reverse_diff) {
            "guarded-passthrough (follow-rename)"
        } else if plan.follow {
            "guarded-passthrough (follow-cold)"
        } else {
            "guarded-passthrough"
        };
        return e.pass(r);
    }
    if plan.has_pickaxe
        && !plan.explicit_no_textconv
        && repo.cfg.has_astextplain_textconv
        && !matches!(idx_src, Ok(Some(ref m)) if (m.repo_flags & index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) == 0)
    {
        return e.pass("guarded-passthrough (textconv)");
    }
    if let Ok(Some(ref m)) = idx_src
        && m.num_commits() <= 512
        && !plan.reverse
        && !any_ps
        && all_predicates_indexed
        && spec.hit_pm(e, m).is_some_and(|pm| pm >= 250)
    {
        return e.pass("guarded-passthrough (small-history)");
    }

    let meta_has_idx = !matches!(meta_plan, NeedlePlan::Unindexed);
    let fl =
        [has_content_filter, meta_all_indexed, meta_has_idx, has_dash_c, repo_has_bdat, strip_skip];
    let ps_pair = (path_set.as_ref(), range_path_set.as_ref());
    let (mut wo, v_revs) =
        match execute_indexed_walk(e, idx_src, qp, &spec, &follow_whole_dag_plan, ps_pair, fl) {
            Ok(pair) => pair,
            Err(route) => return passthrough(git_bin, raw, route),
        };

    let gl_blk = (wo.repo_flags & index::REPO_FLAG_HAS_GITLINKS) != 0
        && repo.has_missing_dircache_gitattributes();
    let warn_attr = (wo.repo_flags & index::REPO_FLAG_WARN_GITATTR) != 0
        || repo.has_warn_worktree_gitattributes();
    if warn_attr || gl_blk || (plan.follow && wo.stage1_walk_ran) {
        return passthrough(git_bin, raw, "guarded-passthrough");
    }
    let has_fh = wo.stage1_walk_ran
        || plan.walk_args.iter().any(|a| a.as_encoded_bytes() == b"--full-history");
    plan.render_full_history = !plan.pathspecs.is_empty() && !plan.follow && has_fh;
    let e = LogEnv { git_bin, raw_args: raw, repo: &repo, head_oid, plan: &plan };

    let v_ps = path_set.is_some() || (v_revs && range_path_set.is_some());
    if let Err(code) = split_warns(e, &mut wo, [has_dash_c, v_ps, v_revs]) {
        return code;
    }

    let heavy = plan.has_pickaxe || has_diff_render;
    let w = if heavy {
        choose_workers(&wo, !plan.pathspecs.is_empty(), cached_parallelism().unwrap_or(1))
    } else {
        1
    };

    let mut rskip = if wo.stage1_walk_ran { 0 } else { in_mem_skip };
    let is_fifo = stdout_is_fifo();
    let wants_fifo = is_fifo
        && !plan.reverse
        && rskip == 0
        && wo.candidates.len() > if heavy { 32 } else { 1024 };
    let stream_unlim =
        plan.is_log() && !wo.candidates.is_empty() && rskip == 0 && plan.max_count.is_none();
    if stream_unlim
        && (w >= 2 || wants_fifo)
        && let Some(code) =
            try_stream(e, &wo.candidates, (w, [false, wants_fifo]), wo.split_warn.as_deref())
    {
        return code;
    }

    let raw_cands = std::mem::take(&mut wo.candidates);
    let Some((final_cands, exact)) = trim_max(e, raw_cands, w, &mut rskip) else {
        return e.pass("guarded-passthrough (verify-fallback)");
    };

    let par_exact =
        plan.is_log() && !plan.reverse && rskip == 0 && plan.max_count.is_some() && exact;
    if par_exact
        && final_cands.len() >= 64
        && w >= 2
        && let Some(code) = try_stream(e, &final_cands, (w, [true, is_fifo]), None)
    {
        return code;
    }

    if plan.is_shortlog() && final_cands.len() > if cfg!(windows) { 512 } else { 1024 } {
        return e.pass("guarded-passthrough (large-shortlog)");
    }

    wo.candidates = final_cands;
    report_executed_route("accelerated-log");
    render_tail(e, &wo, [v_ps, v_revs, compiled_ps_ok], rskip)
}

fn walk_filter(e: LogEnv<'_>, m: Option<MappedIndex>, s: &FilterSpec<'_>) -> Option<WalkOutcome> {
    let walked = run_stage1_walk(e.git_bin, e.plan)?;
    let had = !walked.is_empty();
    match m.and_then(|m| ensure_oids_indexed(e.repo, m, &walked)) {
        Some(m) => {
            let (nd, im, ic) = (s.needle, s.include_merges, s.icase_regex);
            let (filtered, cw) = m.filter_walked_oids(&walked, nd, im, ic);
            let probe = filtered
                .is_empty()
                .then(|| m.cheapest_non_matching_oid_in_slice(&walked, nd, im, ic))
                .flatten();
            let mut wo = WalkOutcome::indexed(filtered, probe, had, cw, &m);
            wo.stage1_walk_ran = true;
            Some(wo)
        }
        None => {
            let (w, fb) = (walked.len().saturating_mul(64), walked.last().copied());
            Some(WalkOutcome {
                candidates: walked,
                fallback_probe_oid: fb,
                walk_had_commits: had,
                cand_words: w,
                total_words: w,
                stage1_walk_ran: true,
                ..WalkOutcome::default()
            })
        }
    }
}

fn choose_workers(wo: &WalkOutcome, has_ps: bool, cpus: usize) -> usize {
    let (n_cands, cw, tw) = (wo.candidates.len(), wo.cand_words, wo.total_words);
    if !wo.pruned_by_index || n_cands < 64 || cpus < 2 || tw == 0 {
        return 1;
    }
    if has_ps {
        return if n_cands >= 512 { 2 } else { 1 };
    }
    if tw < 65_536 || cw.saturating_mul(100) < tw.saturating_mul(50) {
        (n_cands / 48).clamp(2, cpus.clamp(2, 8))
    } else if cw.saturating_mul(100) < tw.saturating_mul(85) && n_cands >= 96 {
        2
    } else {
        1
    }
}
