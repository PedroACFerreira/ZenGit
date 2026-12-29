//! Accelerated `git log`, `git rev-list`, and `git shortlog` query planner & execution engine:
//! `ZGITIDX1` candidate filtering, zero-hit setup/rename-warn caches, and streaming dispatch.

use std::{
    env,
    ffi::OsString,
    fs,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{
    auth::{cache_secret_for_file, keyed_fast_hash64, siphash24_keyed},
    cli::{self, LogPlan},
    guard::{
        self, arm_process_orphan_guard, direct_exec_git, run_git_supervised,
        run_git_supervised_with_fallback,
    },
    index::{
        self, MappedIndex, PathSet, PathWalkResult, QueryPolicy, RepoContext, ensure_oids_indexed,
        load_or_update_index, open_pending_head_window,
    },
    needle::{
        MetaPatternMode, NeedlePlan, PickaxeKind, compile_diff_filter_plan, compile_meta_group_ext,
        compile_needle, conjunct_needle_plans,
    },
    odb::{self, Oid20, hex_oid, serialize_oids_hex_lines},
    plumbing::{
        any_git_trace_enabled, emit_accel_raw_or_fallback, global_args_safe_for_quiet_setup,
        rev_may_name_a_file,
    },
    regex_valid::{is_valid_posix_ere, is_valid_posix_regex},
    render::{
        build_render_argv, build_shortlog_render_argv, build_single_oid_render_argv,
        build_zero_walk_validation_argv, emit_stderr_warn, parallel_render_separator,
        parallel_verify_candidates, run_stage1_walk, spawn_piped_git, stdout_is_fifo,
        stream_render, verify_chunk_with_git,
    },
    stats,
    sys::{
        cache_root_dir, create_private_dir_all, le_u16, le_u64, open_private_ro, open_private_rw,
        read_exact_at_file, user_home_dir, write_all_at_file,
    },
    tools::{self, report_executed_route},
};

#[derive(Clone, Copy)]
pub(crate) struct FilterSpec<'a> {
    pub(crate) needle: &'a NeedlePlan,
    pub(crate) include_merges: bool,
    pub(crate) icase_regex: bool,
    pub(crate) follow: bool,
}

pub(crate) fn execute_accelerated_log(
    git_bin: &Path,
    raw_args: &[OsString],
    mut plan: LogPlan,
) -> i32 {
    if plan.max_count == Some(0) {
        report_executed_route("guarded-passthrough (max-count=0)");
        return run_git_supervised(git_bin, raw_args, None);
    }

    let Some(repo) = RepoContext::resolve(
        git_bin,
        &plan.global_args,
        &plan.cwd_override,
        plan.git_dir_override.as_ref(),
        &plan.cli_cfg,
    ) else {
        report_executed_route("guarded-passthrough");
        return run_git_supervised(git_bin, raw_args, None);
    };
    let Some(head_oid) = repo.head_oid else {
        report_executed_route("guarded-passthrough");
        return run_git_supervised(git_bin, raw_args, None);
    };
    if repo.cfg.passthrough_only
        || repo.cfg.has_unsafe_pretty
        || (plan.has_grep && repo.cfg.has_format_pretty)
        || env::var_os("GIT_ATTR_SOURCE").is_some()
        || env::var_os("GIT_FLUSH").is_some()
        || (!plan.had_dashdash
            && plan
                .positional_revs
                .iter()
                .any(|r| rev_may_name_a_file(&repo.work_base, r)))
    {
        report_executed_route("guarded-passthrough (config-gate)");
        return run_git_supervised(git_bin, raw_args, None);
    }
    arm_process_orphan_guard();

    let eff_grep_mode = plan.effective_grep_mode(&repo.cfg);
    let allow_line_domain = plan.pickaxe_kind != PickaxeKind::GrepG
        && !plan.needle.contains(&b'\n')
        && !plan.has_ignore_diff_flags
        && !plan.has_active_diff_filter();
    // `diffcore-pickaxe.c` always compiles regex pickaxe (`-S --pickaxe-regex`, `-G`) as POSIX ERE,
    // even when `-P` / `grep.patternType=perl` is active for `--grep` / `--author`.
    let needle_plan = if plan.has_pickaxe {
        compile_needle(
            &plan.needle,
            plan.pickaxe_kind,
            plan.ignore_case,
            allow_line_domain,
        )
    } else {
        NeedlePlan::Unindexed
    };

    let meta_pat_mode = match eff_grep_mode {
        2 => MetaPatternMode::Ere,
        3 => MetaPatternMode::Fixed,
        4 => MetaPatternMode::Pcre,
        _ => MetaPatternMode::Bre,
    };
    let mut meta_icase = plan.ignore_case || (plan.is_log() && repo.cfg.grep_icase);
    let notes_safe_for_grep = !plan.is_log()
        || plan.explicit_no_notes
        || (!repo.cfg.has_notes_cfg && !repo.has_any_notes_ref());
    let mailmap_safe_for_ident = !plan.is_log()
        || plan.explicit_no_mailmap
        || (repo.cfg.log_mailmap_off && !plan.explicit_use_mailmap)
        || (!repo.cfg.has_mailmap_cfg && !repo.has_mailmap_file());

    let (meta_plan, meta_all_indexed) = if !plan.has_meta_patterns() {
        (NeedlePlan::Unindexed, true)
    } else if repo.cfg.custom_log_encoding {
        (NeedlePlan::Unindexed, false)
    } else {
        let mut parts = Vec::new();
        let mut all_ok = true;
        let base_icase = meta_icase;
        if !plan.grep_patterns.is_empty() {
            if !plan.invert_grep && notes_safe_for_grep {
                let (gp, saw_ic) = compile_meta_group_ext(
                    &plan.grep_patterns,
                    meta_pat_mode,
                    base_icase,
                    plan.all_match,
                );
                meta_icase |= saw_ic;
                all_ok &= !matches!(gp, NeedlePlan::Unindexed);
                parts.push(gp);
            } else {
                all_ok = false;
            }
        }
        if !plan.author_patterns.is_empty() {
            if mailmap_safe_for_ident {
                let (ap, saw_ic) =
                    compile_meta_group_ext(&plan.author_patterns, meta_pat_mode, base_icase, false);
                meta_icase |= saw_ic;
                all_ok &= !matches!(ap, NeedlePlan::Unindexed);
                parts.push(ap);
            } else {
                all_ok = false;
            }
        }
        if !plan.committer_patterns.is_empty() {
            if mailmap_safe_for_ident {
                let (cp, saw_ic) = compile_meta_group_ext(
                    &plan.committer_patterns,
                    meta_pat_mode,
                    base_icase,
                    false,
                );
                meta_icase |= saw_ic;
                all_ok &= !matches!(cp, NeedlePlan::Unindexed);
                parts.push(cp);
            } else {
                all_ok = false;
            }
        }
        let combined = parts
            .into_iter()
            .reduce(conjunct_needle_plans)
            .unwrap_or(NeedlePlan::Unindexed);
        let is_idx = all_ok && !matches!(combined, NeedlePlan::Unindexed);
        (combined, is_idx)
    };

    let copies_blocks = plan.cli_copy_count >= 2
        || (plan.cli_copy_count >= 1 && repo.cfg.renames_copies)
        || (plan.has_reverse_diff && (plan.cli_copy_count >= 1 || repo.cfg.renames_copies));
    let textconv_blocks = plan.has_pickaxe
        && !plan.explicit_no_textconv
        && (repo.cfg.has_textconv_driver || repo.has_live_astextplain_attr());
    let has_first_parent = plan
        .walk_args
        .iter()
        .any(|a| a.as_encoded_bytes() == b"--first-parent");
    let config_merge = repo.cfg.config_merge_diff && !plan.explicit_no_diff_merges;
    let include_merges = if plan.no_merges || plan.follow {
        false
    } else if plan.has_pickaxe || plan.has_active_diff_filter() {
        plan.has_merge_diff || config_merge || has_first_parent
    } else {
        true
    };
    let icase_regex = plan.ignore_case && plan.pickaxe_kind.is_regex();
    let has_dash_c = plan
        .global_args
        .iter()
        .any(|a| a.as_encoded_bytes() == b"-c");

    let precompose_blocks = repo.cfg.effective_precompose_unicode()
        && ((plan.has_pickaxe && !plan.needle.is_ascii())
            || plan.grep_patterns.iter().any(|p| !p.is_ascii())
            || plan.author_patterns.iter().any(|p| !p.is_ascii())
            || plan.committer_patterns.iter().any(|p| !p.is_ascii())
            || plan
                .pathspecs
                .iter()
                .any(|p| !p.as_encoded_bytes().is_ascii()));
    let invalid_pickaxe = plan.has_pickaxe
        && (plan.needle.is_empty()
            || plan.needle.contains(&0)
            || (plan.pickaxe_kind.is_regex()
                && ((!plan.needle.is_ascii() && plan.needle.contains(&b'['))
                    || !is_valid_posix_ere(&plan.needle, plan.ignore_case))));
    let invalid_meta = plan
        .grep_patterns
        .iter()
        .chain(plan.author_patterns.iter())
        .chain(plan.committer_patterns.iter())
        .any(|p| p.contains(&0));
    let repo_has_bdat = !plan.pathspecs.is_empty() && repo.has_commit_graph_changed_paths();
    let index_allowed = !plan.force_index_off
        && !repo.cfg.index_off
        && !copies_blocks
        && !textconv_blocks
        && !precompose_blocks
        && !invalid_pickaxe
        && !invalid_meta;
    let compiled_ps = (index_allowed
        && !plan.has_merge_diff
        && !config_merge
        && !plan.pathspecs.is_empty()
        && !has_dash_c
        && !repo.has_ambiguous_head_ref())
    .then(|| PathSet::compile(&plan, &repo))
    .flatten();
    let df_exact_paths = (!plan.has_full_diff)
        .then(|| compiled_ps.as_ref().and_then(|ps| ps.exact_repo_paths()))
        .flatten();
    let follow_whole_dag_plan = if plan.follow {
        let unnarrowed_df =
            compile_diff_filter_plan(plan.diff_filter_mask, plan.has_reverse_diff, None);
        conjunct_needle_plans(needle_plan.clone(), unnarrowed_df)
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
    let needle_plan = conjunct_needle_plans(needle_plan, diff_filter_plan);
    let all_predicates_indexed = meta_all_indexed
        && diff_filter_all_indexed
        && (!plan.has_since_bound || plan.min_commit_ts.is_some())
        && (!plan.has_until_bound || plan.max_commit_ts.is_some());

    let compiled_ps_ok = compiled_ps.is_some();
    let path_set = (!has_first_parent && plan.is_plain_head_revs)
        .then(|| compiled_ps.clone())
        .flatten();
    let range_path_set = path_set.is_none().then_some(compiled_ps).flatten();
    let has_content_filter = !matches!(needle_plan, NeedlePlan::Unindexed)
        || !matches!(meta_plan, NeedlePlan::Unindexed)
        || plan.only_merges
        || plan.min_commit_ts.is_some()
        || plan.max_commit_ts.is_some();
    let has_narrow_date_path =
        plan.min_commit_ts.is_some() && (path_set.is_some() || range_path_set.is_some());
    if plan.follow {
        let single_exact_file = path_set
            .as_ref()
            .or(range_path_set.as_ref())
            .and_then(|ps| ps.exact_repo_paths())
            .is_some_and(|v| v.len() == 1 && !v[0].1);
        if !single_exact_file {
            report_executed_route("guarded-passthrough (follow)");
            return run_git_supervised(git_bin, raw_args, None);
        }
    }
    if plan.is_rev_list_count()
        && index_allowed
        && repo.is_trusted_same_owner_worktree()
        && global_args_safe_for_quiet_setup(&plan.global_args)
        && !any_git_trace_enabled()
        && !plan.uses_custom_pretty_alias
        && plan.render_args.iter().all(|a| {
            matches!(
                a.as_encoded_bytes(),
                b"--count" | b"--left-right" | b"--no-merges" | b"--merges" | b"--first-parent"
            )
        })
        && (!plan.is_rev_list_left_right()
            || (plan.skip_count.is_none() && plan.max_count.is_none() && !has_first_parent))
        && matches!(needle_plan, NeedlePlan::Unindexed)
        && !plan.has_meta_patterns()
        && !plan.has_active_diff_filter()
        && !plan.has_since_bound
        && !plan.has_until_bound
        && plan.pathspecs.is_empty()
        && !has_dash_c
        && !repo.has_ambiguous_head_ref()
    {
        let (pending_base, extra_tips, count_mapped) = if plan.is_plain_head_walk {
            match repo.open_warm_index() {
                Some(m) => (None, 0usize, Some(m)),
                None => match open_pending_head_window(&repo, &head_oid) {
                    Some((tips, base_oid, m)) => (
                        Some(base_oid),
                        if plan.only_merges { 0 } else { tips.len() },
                        Some(m),
                    ),
                    None => (None, 0, None),
                },
            }
        } else {
            (None, 0usize, repo.open_any_valid_index(git_bin))
        };
        if let Some(m) = count_mapped {
            let count_policy = QueryPolicy {
                exclude_merges: plan.no_merges,
                only_merges: plan.only_merges,
                ..QueryPolicy::default()
            };
            let m = m.with_query_policy(count_policy);
            if (m.repo_flags & index::REPO_FLAG_WARN_GITATTR) == 0
                && !repo.has_warn_worktree_gitattributes()
            {
                if plan.is_rev_list_left_right() {
                    let lr = if plan.is_plain_head_walk {
                        let target_hd = pending_base.unwrap_or(head_oid);
                        m.count_cached_head_walk(&repo, &target_hd)
                            .map(|n| (0usize, n.saturating_add(extra_tips)))
                    } else {
                        let gw = strip_meta_walk_args(&plan.walk_args, true);
                        m.count_left_right_graph_walk(&repo, &gw, plan.had_dashdash)
                    };
                    if let Some((lc, rc)) = lr {
                        let out_line = format!("{lc}\t{rc}\n");
                        if let Some(code) = emit_accel_raw_or_fallback(out_line.as_bytes()) {
                            std::mem::forget(m);
                            return code;
                        }
                    }
                } else {
                    let counted = if plan.is_plain_head_walk {
                        let target_hd = pending_base.unwrap_or(head_oid);
                        m.count_cached_head_walk(&repo, &target_hd)
                            .map(|n| n.saturating_add(extra_tips))
                    } else {
                        let gw = strip_meta_walk_args(&plan.walk_args, true);
                        m.count_graph_walk(&repo, &gw, plan.had_dashdash)
                            .or_else(|| {
                                if gw.len() == 2
                                    && gw[0].as_encoded_bytes() == b"--first-parent"
                                    && gw[1].as_encoded_bytes() == b"HEAD"
                                    && let Some((tips, base_oid, base_m)) =
                                        open_pending_head_window(&repo, &head_oid)
                                {
                                    let bh_hex = hex_oid(&base_oid);
                                    let base_m = base_m.with_query_policy(count_policy);
                                    let base_gw = vec![
                                        OsString::from("--first-parent"),
                                        OsString::from(bh_hex.as_str()),
                                    ];
                                    let extra = if plan.only_merges { 0 } else { tips.len() };
                                    base_m
                                        .count_graph_walk(&repo, &base_gw, plan.had_dashdash)
                                        .map(|n| n.saturating_add(extra))
                                } else {
                                    None
                                }
                            })
                    };
                    if let Some(raw_cnt) = counted {
                        let after_skip = raw_cnt.saturating_sub(plan.skip_count.unwrap_or(0));
                        let final_cnt = plan.max_count.map_or(after_skip, |n| after_skip.min(n));
                        let out_line = format!("{final_cnt}\n");
                        if let Some(code) = emit_accel_raw_or_fallback(out_line.as_bytes()) {
                            std::mem::forget(m);
                            return code;
                        }
                    }
                }
            }
        } else {
            index::maybe_spawn_background_autowarm(git_bin, &repo);
        }
    }

    let use_index = index_allowed
        && (has_content_filter
            || has_narrow_date_path
            || (plan.follow && (path_set.is_some() || range_path_set.is_some()))
            || ((path_set.is_some() || range_path_set.is_some()) && !repo_has_bdat));
    let spec = FilterSpec {
        needle: &needle_plan,
        include_merges,
        icase_regex,
        follow: plan.follow,
    };
    let has_diff_render = plan.render_args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        matches!(
            b,
            b"-p"
                | b"-u"
                | b"--patch"
                | b"-c"
                | b"--cc"
                | b"-m"
                | b"--remerge-diff"
                | b"--stat"
                | b"--numstat"
                | b"--shortstat"
                | b"--raw"
                | b"--dirstat"
                | b"--summary"
                | b"--compact-summary"
                | b"--name-only"
                | b"--name-status"
                | b"--word-diff"
        ) || b.starts_with(b"-U")
            || b.starts_with(b"--unified")
            || b.starts_with(b"--diff-merges")
            || b.starts_with(b"--stat=")
            || b.starts_with(b"--dirstat=")
            || b.starts_with(b"--word-diff=")
    });
    let tiny_bounded_out =
        !plan.reverse && !has_diff_render && plan.max_count.is_some_and(|n| n <= 8);
    let can_direct_exec_passthrough = |tiny_ok: bool| -> bool {
        tiny_ok
            && !std::io::stdout().is_terminal()
            && !guard::is_already_orphaned()
            && env::var_os("ZGIT_PIPE_STALL_SECS").is_none()
            && env::var_os("ZGIT_ORPHAN_STALL_SECS").is_none()
            && !any_git_trace_enabled()
    };

    if plan.is_rev_list_left_right() {
        if can_direct_exec_passthrough(tiny_bounded_out) {
            report_executed_route("guarded-passthrough");
            guard::direct_exec_git(git_bin, raw_args, None);
        }
        report_executed_route("guarded-passthrough");
        return run_git_supervised(git_bin, raw_args, None);
    }

    if !use_index {
        if index_allowed
            && plan.is_log()
            && plan.has_pickaxe
            && matches!(needle_plan, NeedlePlan::Unindexed)
            && plan.is_plain_head_walk
            && !plan.reverse
            && !plan.follow
            && plan.pathspecs.is_empty()
            && plan.max_count.is_none()
            && plan.in_memory_skip() == 0
            && plan.skip_count.is_none()
            && !plan.has_active_diff_filter()
            && !has_dash_c
            && !repo.has_ambiguous_head_ref()
            && !any_git_trace_enabled()
            && !std::io::stdout().is_terminal()
            && matches!(
                plan.cli_rename_limit.or(repo.cfg.rename_limit),
                None | Some(Ok(..=0)) | Some(Ok(400..))
            )
            && let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
            && cpus >= 2
            && let Some(m) = repo.open_warm_index()
            && m.num_commits() >= 1_500
            && (m.repo_flags & index::REPO_FLAG_WARN_GITATTR) == 0
            && !repo.has_warn_worktree_gitattributes()
            && !((m.repo_flags & index::REPO_FLAG_HAS_GITLINKS) != 0
                && repo.has_missing_dircache_gitattributes())
            && !(repo.cfg.has_astextplain_textconv
                && !plan.explicit_no_textconv
                && (m.repo_flags & index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) != 0)
            && (!plan.has_since_bound || (m.repo_flags & index::REPO_FLAG_CLOCK_SKEW) == 0)
        {
            let copy_det =
                plan.cli_copy_count > 0 || (!plan.explicit_no_renames && repo.cfg.renames_copies);
            let m = m.with_query_policy(QueryPolicy {
                explicit_no_renames: plan.explicit_no_renames,
                custom_rename_limit: false,
                copy_detection: copy_det,
                meta_plan: Some(&meta_plan),
                meta_icase,
                exclude_merges: plan.no_merges,
                only_merges: plan.only_merges,
                min_commit_ts: plan.min_commit_ts,
                max_commit_ts: plan.max_commit_ts,
            });
            let is_fifo = stdout_is_fifo();
            if let Some(fw) = m.filter_cached_head_walk(
                &repo,
                &head_oid,
                &NeedlePlan::Unindexed,
                include_merges,
                icase_regex,
            ) && fw.candidates.len() >= 1_024
                && let workers = (fw.candidates.len() / 256).clamp(2, cpus.min(8))
                && let Ok(fmt_mode) =
                    parallel_render_separator(&plan, &repo, fw.candidates.len(), false, is_fifo)
                && let Some(code) = stream_render(
                    git_bin,
                    &plan,
                    &fw.candidates,
                    fmt_mode,
                    workers,
                    false,
                    is_fifo,
                )
            {
                report_executed_route("accelerated-log (parallel-render)");
                return code;
            }
        }
        if index_allowed && (repo_has_bdat || plan.has_pickaxe) {
            index::maybe_spawn_background_autowarm(git_bin, &repo);
        }
        report_executed_route(if repo_has_bdat {
            "guarded-passthrough (native-bdat)"
        } else {
            "guarded-passthrough (unindexed)"
        });
        return run_git_supervised(git_bin, raw_args, None);
    }

    let eff_rl = plan.cli_rename_limit.or(repo.cfg.rename_limit);
    let small_rename_limit = matches!(eff_rl, Some(Ok(1..=399)));
    if matches!(eff_rl, Some(Err(())))
        || (small_rename_limit
            && (plan.in_memory_skip() > 0
                || plan.max_count.is_some()
                || plan.has_active_diff_filter()))
    {
        report_executed_route("guarded-passthrough");
        return run_git_supervised(git_bin, raw_args, None);
    }
    let copy_detection =
        plan.cli_copy_count > 0 || (!plan.explicit_no_renames && repo.cfg.renames_copies);
    let apply_query_policy = |m: MappedIndex| {
        m.with_query_policy(QueryPolicy {
            explicit_no_renames: plan.explicit_no_renames,
            custom_rename_limit: small_rename_limit,
            copy_detection,
            meta_plan: Some(&meta_plan),
            meta_icase,
            exclude_merges: plan.no_merges,
            only_merges: plan.only_merges,
            min_commit_ts: plan.min_commit_ts,
            max_commit_ts: plan.max_commit_ts,
        })
    };

    let in_mem_skip = plan.in_memory_skip();
    let raw_warm = repo.open_warm_index().map(apply_query_policy);
    let has_usable_index = raw_warm.is_some() || repo.has_current_format_index();
    let plain_since_only = plan.has_since_bound
        && !plan.has_until_bound
        && !plan.has_pickaxe
        && !plan.has_active_diff_filter()
        && !plan.has_meta_patterns()
        && !plan.only_merges
        && plan.pathspecs.is_empty();
    if plain_since_only {
        let use_stock_since = match &raw_warm {
            None => true,
            Some(m) => plan.min_commit_ts.is_none_or(|min_ts| {
                m.head_commit_ts(&repo, &head_oid)
                    .is_some_and(|hts| hts >= min_ts)
            }),
        };
        if use_stock_since {
            if raw_warm.is_none() {
                index::maybe_spawn_background_autowarm(git_bin, &repo);
            }
            report_executed_route("guarded-passthrough (since-head)");
            if can_direct_exec_passthrough(tiny_bounded_out) {
                direct_exec_git(git_bin, raw_args, None);
            }
            return run_git_supervised(git_bin, raw_args, None);
        }
    }
    let can_use_pending_window = plan.is_plain_head_walk
        && !plan.reverse
        && has_content_filter
        && !has_dash_c
        && !repo.has_ambiguous_head_ref()
        && strip_meta_walk_args(
            &plan.walk_args,
            in_mem_skip > 0 || plan.skip_count == Some(0),
        )
        .iter()
        .all(|a| {
            let b = a.as_encoded_bytes();
            !b.is_empty() && (b == b"HEAD" || b.starts_with(b"-"))
        });
    let early_pending = (raw_warm.is_none() && use_index && can_use_pending_window)
        .then(|| open_pending_head_window(&repo, &head_oid))
        .flatten();
    if let Some((ref tips, _, _)) = early_pending
        && tips.len() >= 4
    {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
    }

    // Cold or stale-format repos: build inline only for whole-repo `-S`/`-G` pickaxe whose `--since`
    // window isn't already bounded to `<= 256` recent commits.
    let cold_or_stale_bounded_since = raw_warm.is_none()
        && early_pending.is_none()
        && plan.has_since_bound
        && plan
            .min_commit_ts
            .is_some_and(|min_ts| repo.odb_since_window_bounded(&head_oid, min_ts, 256));
    if (!has_usable_index
        && (!plan.has_pickaxe
            || !plan.pathspecs.is_empty()
            || (!plan.reverse
                && plan
                    .max_count
                    .is_some_and(|n| n.saturating_add(in_mem_skip) <= 128))))
        || cold_or_stale_bounded_since
    {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        report_executed_route("guarded-passthrough (cold-scoped)");
        return run_git_supervised(git_bin, raw_args, None);
    }
    let warm_pre = raw_warm;
    if !plan.reverse
        && let Some(raw_n) = plan.max_count
        && raw_n.saturating_add(in_mem_skip) <= 512
    {
        let n = raw_n.saturating_add(in_mem_skip);
        let meta_only_walk =
            !plan.has_pickaxe && !plan.has_active_diff_filter() && path_set.is_none();
        let path_only_small = !has_content_filter
            && path_set.is_some()
            && !plan.follow
            && n <= 64
            && warm_pre.as_ref().is_some_and(|m| m.num_commits() >= 1_024);
        let probe_window = if meta_only_walk {
            n.saturating_mul(48).clamp(128, 1536)
        } else if path_only_small {
            if n <= 5 {
                n.saturating_mul(32).clamp(64, 384)
            } else {
                n.saturating_mul(8).clamp(64, 1024)
            }
        } else if n <= 16 {
            n.saturating_mul(48).clamp(96, 512)
        } else {
            n.saturating_mul(3).clamp(64, 768)
        };
        let need_hits = if meta_only_walk || path_only_small || n <= 16 {
            n
        } else {
            (n.saturating_mul(3) / 4).max(1)
        };
        match &warm_pre {
            None if early_pending.is_none() && n <= 8 => {
                index::maybe_spawn_background_autowarm(git_bin, &repo);
                report_executed_route("guarded-passthrough (small-n)");
                return run_git_supervised(git_bin, raw_args, None);
            }
            Some(m)
                if (n <= 8 && m.num_commits() <= 384)
                    || ((has_content_filter || path_only_small)
                        && all_predicates_indexed
                        && m.has_early_head_hits(
                            &repo,
                            &head_oid,
                            &spec,
                            path_set.as_ref(),
                            probe_window,
                            need_hits,
                        ))
                    || (path_set.is_none()
                        && all_predicates_indexed
                        && n <= 64
                        && m.estimate_head_hit_permille(
                            &repo,
                            &head_oid,
                            &needle_plan,
                            include_merges,
                            icase_regex,
                        )
                        .is_some_and(|pm| pm >= 200)) =>
            {
                report_executed_route("guarded-passthrough (dense-head-n)");
                if can_direct_exec_passthrough((n <= 8 || path_only_small) && !has_diff_render) {
                    direct_exec_git(git_bin, raw_args, None);
                }
                return run_git_supervised(git_bin, raw_args, None);
            }
            _ => {}
        }
    }

    let (mapped_opt, pending_window) = match warm_pre {
        Some(m) => (Some(m), None),
        None if use_index => {
            if let Some((tips, base_oid, bm)) = early_pending {
                (None, Some((tips, base_oid, apply_query_policy(bm))))
            } else {
                (
                    load_or_update_index(git_bin, &repo, &plan.global_args, false)
                        .map(apply_query_policy),
                    None,
                )
            }
        }
        None => (None, None),
    };

    if !has_content_filter && mapped_opt.is_none() {
        report_executed_route("guarded-passthrough");
        return run_git_supervised(git_bin, raw_args, None);
    }

    if plan.has_pickaxe && !plan.explicit_no_textconv && repo.cfg.has_astextplain_textconv {
        let idx_flags = mapped_opt
            .as_ref()
            .map(|m| m.repo_flags)
            .or_else(|| pending_window.as_ref().map(|(_, _, bm)| bm.repo_flags));
        if idx_flags.is_none_or(|fl| (fl & index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) != 0)
            || pending_window.is_some()
        {
            report_executed_route("guarded-passthrough (textconv)");
            return run_git_supervised(git_bin, raw_args, None);
        }
    }

    if plan.follow && (plan.only_merges || plan.has_reverse_diff) {
        report_executed_route("guarded-passthrough (follow-rename)");
        return run_git_supervised(git_bin, raw_args, None);
    }
    if plan.follow && mapped_opt.is_none() {
        report_executed_route("guarded-passthrough (follow-cold)");
        return run_git_supervised(git_bin, raw_args, None);
    }

    if let Some(ref m) = mapped_opt
        && m.num_commits() <= 512
        && !plan.reverse
        && path_set.is_none()
        && range_path_set.is_none()
        && all_predicates_indexed
        && m.estimate_head_hit_permille(&repo, &head_oid, &needle_plan, include_merges, icase_regex)
            .is_some_and(|pm| pm >= 250)
    {
        report_executed_route("guarded-passthrough (small-history)");
        return run_git_supervised(git_bin, raw_args, None);
    }

    let since_skew_safe = |m: &MappedIndex| -> bool {
        !plan.has_since_bound || (m.repo_flags & index::REPO_FLAG_CLOCK_SKEW) == 0
    };
    let strip_skip_in_graph = in_mem_skip > 0 || plan.skip_count == Some(0);

    let mut verified_graph_revs = false;
    let wo = if let Some((mut tip_oids, base_head, base_mapped)) = pending_window {
        if since_skew_safe(&base_mapped)
            && let Some(fw) = base_mapped.filter_cached_head_walk(
                &repo,
                &base_head,
                &needle_plan,
                include_merges,
                icase_regex,
            )
        {
            let tip_words = tip_oids.len() * 64;
            tip_oids.extend(fw.candidates);
            let probe = if tip_oids.is_empty() {
                fw.fallback_probe
            } else {
                None
            };
            WalkOutcome {
                candidates: tip_oids,
                fallback_probe_oid: probe,
                walk_had_commits: true,
                cand_words: fw.cand_words.saturating_add(tip_words),
                total_words: base_mapped.total_words().saturating_add(tip_words),
                pruned_by_index: true,
                repo_flags: base_mapped.repo_flags,
                stage1_walk_ran: false,
                warn_only_oids: Vec::new(),
                any_real_rename_heavy: true,
            }
        } else {
            let rebuilt = load_or_update_index(git_bin, &repo, &plan.global_args, false)
                .map(apply_query_policy);
            let Some(w) = walk_and_filter(git_bin, &repo, &plan, rebuilt, &spec) else {
                report_executed_route("guarded-passthrough");
                return run_git_supervised(git_bin, raw_args, None);
            };
            w
        }
    } else {
        match mapped_opt {
            Some(mapped)
                if plan.is_plain_head_walk
                    && has_content_filter
                    && !has_dash_c
                    && !repo.has_ambiguous_head_ref()
                    && since_skew_safe(&mapped) =>
            {
                if let Some(fw) = mapped.filter_cached_head_walk(
                    &repo,
                    &head_oid,
                    &needle_plan,
                    include_merges,
                    icase_regex,
                ) {
                    WalkOutcome {
                        candidates: fw.candidates,
                        fallback_probe_oid: fw.fallback_probe,
                        walk_had_commits: true,
                        cand_words: fw.cand_words,
                        total_words: mapped.total_words(),
                        pruned_by_index: true,
                        repo_flags: mapped.repo_flags,
                        stage1_walk_ran: false,
                        warn_only_oids: fw.warn_only_oids,
                        any_real_rename_heavy: fw.any_real_rename_heavy,
                    }
                } else {
                    let healed = if mapped.has_corrupt_block() {
                        drop(mapped);
                        load_or_update_index(git_bin, &repo, &plan.global_args, true)
                            .map(apply_query_policy)
                    } else {
                        Some(mapped)
                    };
                    let Some(w) = walk_and_filter(git_bin, &repo, &plan, healed, &spec) else {
                        report_executed_route("guarded-passthrough");
                        return run_git_supervised(git_bin, raw_args, None);
                    };
                    w
                }
            }
            Some(mapped) if path_set.is_some() && since_skew_safe(&mapped) => {
                let ps = path_set.as_ref().unwrap();
                match mapped.filter_cached_path_head_walk(
                    &repo,
                    &head_oid,
                    &spec,
                    ps,
                    repo_has_bdat,
                ) {
                    PathWalkResult::Filtered(mut filtered, cw, probe) => {
                        if plan.reverse {
                            filtered.reverse();
                        }
                        WalkOutcome {
                            candidates: filtered,
                            fallback_probe_oid: probe,
                            walk_had_commits: true,
                            cand_words: cw,
                            total_words: mapped.total_words(),
                            pruned_by_index: true,
                            repo_flags: mapped.repo_flags,
                            stage1_walk_ran: false,
                            warn_only_oids: Vec::new(),
                            any_real_rename_heavy: false,
                        }
                    }
                    PathWalkResult::PreferNativeBdat => {
                        drop(mapped);
                        report_executed_route("guarded-passthrough (native-bdat)");
                        return run_git_supervised(git_bin, raw_args, None);
                    }
                    PathWalkResult::FallbackStage1 => {
                        if !has_content_filter {
                            drop(mapped);
                            report_executed_route("guarded-passthrough");
                            return run_git_supervised(git_bin, raw_args, None);
                        }
                        if plan.follow {
                            // Even when merges along `--follow` may switch the followed path,
                            // a whole-history content-only probe across `HEAD`'s entire DAG
                            // (`filter_cached_head_walk`, ignoring pathspecs) with zero hits
                            // proves no commit under ANY path could match!
                            if !has_dash_c
                                && !repo.has_ambiguous_head_ref()
                                && since_skew_safe(&mapped)
                                && !matches!(follow_whole_dag_plan, NeedlePlan::Unindexed)
                                && let Some(fw) = mapped.filter_cached_head_walk(
                                    &repo,
                                    &head_oid,
                                    &follow_whole_dag_plan,
                                    include_merges,
                                    icase_regex,
                                )
                                && fw.candidates.is_empty()
                                && fw.warn_only_oids.is_empty()
                            {
                                WalkOutcome {
                                    candidates: fw.candidates,
                                    fallback_probe_oid: fw.fallback_probe,
                                    walk_had_commits: true,
                                    cand_words: fw.cand_words,
                                    total_words: mapped.total_words(),
                                    pruned_by_index: true,
                                    repo_flags: mapped.repo_flags,
                                    stage1_walk_ran: false,
                                    warn_only_oids: Vec::new(),
                                    any_real_rename_heavy: false,
                                }
                            } else {
                                drop(mapped);
                                report_executed_route("guarded-passthrough");
                                return run_git_supervised(git_bin, raw_args, None);
                            }
                        } else {
                            let valid_mapped =
                                if !mapped.has_corrupt_block() && mapped.verify_words() {
                                    Some(mapped)
                                } else {
                                    drop(mapped);
                                    load_or_update_index(git_bin, &repo, &plan.global_args, true)
                                        .map(apply_query_policy)
                                };
                            let Some(w) =
                                walk_and_filter(git_bin, &repo, &plan, valid_mapped, &spec)
                            else {
                                report_executed_route("guarded-passthrough");
                                return run_git_supervised(git_bin, raw_args, None);
                            };
                            w
                        }
                    }
                }
            }
            Some(mapped)
                if path_set.is_none()
                    && (plan.pathspecs.is_empty() || range_path_set.is_some())
                    && (has_content_filter || range_path_set.is_some())
                    && (!plan.has_meta_patterns()
                        || meta_all_indexed
                        || plan.has_pickaxe
                        || !matches!(meta_plan, NeedlePlan::Unindexed))
                    && !has_dash_c
                    && !repo.has_ambiguous_head_ref()
                    && since_skew_safe(&mapped) =>
            {
                let graph_walk_args = strip_meta_walk_args(&plan.walk_args, strip_skip_in_graph);
                if let Some((filtered, cw, probe, had_commits)) = mapped.filter_graph_walk(
                    &repo,
                    &graph_walk_args,
                    plan.had_dashdash,
                    &spec,
                    range_path_set.as_ref(),
                ) {
                    verified_graph_revs = true;
                    WalkOutcome {
                        candidates: filtered,
                        fallback_probe_oid: probe,
                        walk_had_commits: had_commits,
                        cand_words: cw,
                        total_words: mapped.total_words(),
                        pruned_by_index: true,
                        repo_flags: mapped.repo_flags,
                        stage1_walk_ran: false,
                        warn_only_oids: Vec::new(),
                        any_real_rename_heavy: false,
                    }
                } else {
                    if !has_content_filter || plan.follow {
                        drop(mapped);
                        report_executed_route("guarded-passthrough");
                        return run_git_supervised(git_bin, raw_args, None);
                    }
                    let healed = if mapped.has_corrupt_block() {
                        drop(mapped);
                        load_or_update_index(git_bin, &repo, &plan.global_args, true)
                            .map(apply_query_policy)
                    } else {
                        Some(mapped)
                    };
                    let Some(w) = walk_and_filter(git_bin, &repo, &plan, healed, &spec) else {
                        report_executed_route("guarded-passthrough");
                        return run_git_supervised(git_bin, raw_args, None);
                    };
                    w
                }
            }
            other => {
                if !has_content_filter || plan.follow {
                    report_executed_route("guarded-passthrough");
                    return run_git_supervised(git_bin, raw_args, None);
                }
                let Some(w) = walk_and_filter(git_bin, &repo, &plan, other, &spec) else {
                    report_executed_route("guarded-passthrough");
                    return run_git_supervised(git_bin, raw_args, None);
                };
                w
            }
        }
    };
    let WalkOutcome {
        mut candidates,
        fallback_probe_oid,
        walk_had_commits,
        mut cand_words,
        total_words,
        pruned_by_index,
        repo_flags,
        stage1_walk_ran,
        warn_only_oids,
        any_real_rename_heavy,
    } = wo;

    let missing_wt_gitattr_with_gitlinks = (repo_flags & index::REPO_FLAG_HAS_GITLINKS) != 0
        && repo.has_missing_dircache_gitattributes();
    if (repo_flags & index::REPO_FLAG_WARN_GITATTR) != 0
        || missing_wt_gitattr_with_gitlinks
        || (plan.follow && stage1_walk_ran)
        || repo.has_warn_worktree_gitattributes()
    {
        report_executed_route("guarded-passthrough");
        return run_git_supervised(git_bin, raw_args, None);
    }
    plan.render_full_history = !plan.pathspecs.is_empty()
        && !plan.follow
        && (stage1_walk_ran
            || plan
                .walk_args
                .iter()
                .any(|a| a.as_encoded_bytes() == b"--full-history"));

    let mut split_warn_bytes: Option<Vec<u8>> = None;
    if !warn_only_oids.is_empty()
        && !any_real_rename_heavy
        && plan.is_log()
        && plan.has_pickaxe
        && !plan.reverse
        && plan.max_count.is_none()
        && in_mem_skip == 0
        && plan.skip_count.is_none()
        && plan.pathspecs.is_empty()
        && !plan.has_active_diff_filter()
        && !plan.has_meta_patterns()
        && !has_dash_c
        && global_args_safe_for_quiet_setup(&plan.global_args)
        && !std::io::stdout().is_terminal()
        && !any_git_trace_enabled()
    {
        let mut wi = 0usize;
        let mut real_cands =
            Vec::with_capacity(candidates.len().saturating_sub(warn_only_oids.len()));
        for &c in &candidates {
            if wi < warn_only_oids.len() && c == warn_only_oids[wi] {
                wi += 1;
            } else {
                real_cands.push(c);
            }
        }
        if (real_cands.is_empty() || !guard::stdout_and_stderr_share_target())
            && let Some(wb) =
                lookup_or_populate_rename_warns(git_bin, &plan, &repo, &warn_only_oids)
        {
            if real_cands.is_empty() {
                let verified_ps_early =
                    path_set.is_some() || (verified_graph_revs && range_path_set.is_some());
                let setup_probe = fallback_probe_oid.as_ref().or(Some(&head_oid));
                if (walk_had_commits || verified_ps_early || verified_graph_revs)
                    && can_skip_zero_hit_git_probe(
                        &plan,
                        &repo,
                        verified_ps_early,
                        verified_graph_revs,
                    )
                    && git_accepts_setup_silently(git_bin, &plan, &repo, setup_probe)
                {
                    emit_stderr_warn(&wb);
                    tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
                    report_executed_route("accelerated-log");
                    return 0;
                }
            } else {
                cand_words = cand_words.min(real_cands.len().saturating_mul(256));
                candidates = real_cands;
                split_warn_bytes = Some(wb);
            }
        }
    }

    let heavy_render = plan.has_pickaxe || has_diff_render;
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let desired_workers = if heavy_render {
        choose_render_workers(
            candidates.len(),
            cand_words,
            total_words,
            pruned_by_index,
            !plan.pathspecs.is_empty(),
            cpus,
        )
    } else {
        1
    };

    let mut render_skip = if stage1_walk_ran { 0 } else { in_mem_skip };
    let had_render_skip = render_skip > 0;

    let is_fifo = stdout_is_fifo();
    let fifo_thresh = if heavy_render { 32 } else { 1024 };
    let wants_progressive_fifo =
        is_fifo && !plan.reverse && render_skip == 0 && candidates.len() > fifo_thresh;
    if plan.is_log()
        && !candidates.is_empty()
        && render_skip == 0
        && (desired_workers >= 2 || wants_progressive_fifo)
        && plan.max_count.is_none()
        && let Ok(fmt_mode) = parallel_render_separator(
            &plan,
            &repo,
            candidates.len(),
            false,
            wants_progressive_fifo,
        )
        && let Some(code) = stream_render(
            git_bin,
            &plan,
            &candidates,
            fmt_mode,
            desired_workers,
            false,
            wants_progressive_fifo,
        )
    {
        if code == 0
            && let Some(ref wb) = split_warn_bytes
        {
            emit_stderr_warn(wb);
        }
        report_executed_route("accelerated-log (parallel-render)");
        return code;
    }

    let verify_failed = AtomicBool::new(false);
    let (final_candidates, verified_exact) = if candidates.is_empty() {
        (Vec::new(), true)
    } else if !plan.reverse
        && !any_git_trace_enabled()
        && let Some(n) = plan.max_count
    {
        let need = n.saturating_add(render_skip);
        let direct_cap = if desired_workers < 2 && render_skip == 0 && !plan.is_shortlog() {
            need.saturating_mul(64).clamp(2048, 8192)
        } else {
            need.saturating_mul(4).clamp(64, 384)
        };
        if candidates.len() <= direct_cap {
            (candidates, false)
        } else {
            let head_slice = &candidates[..candidates.len().min(32)];
            let head_hits = verify_chunk_with_git(git_bin, &plan, head_slice, &verify_failed);
            let mut exact = if head_hits.len() >= need {
                head_hits[..need].to_vec()
            } else {
                let mut ex = head_hits;
                ex.extend(parallel_verify_candidates(
                    git_bin,
                    &plan,
                    &candidates[head_slice.len()..],
                    Some(need - ex.len()),
                    &verify_failed,
                ));
                ex.truncate(need);
                ex
            };
            if render_skip > 0 {
                exact = if exact.len() > render_skip {
                    exact[render_skip..(render_skip + n).min(exact.len())].to_vec()
                } else {
                    Vec::new()
                };
                render_skip = 0;
            }
            (exact, true)
        }
    } else {
        (candidates, false)
    };

    if plan.max_count.is_some() && verify_failed.load(Ordering::Relaxed) {
        report_executed_route("guarded-passthrough (verify-fallback)");
        return run_git_supervised(git_bin, raw_args, None);
    }

    if plan.is_log()
        && !plan.reverse
        && render_skip == 0
        && plan.max_count.is_some()
        && verified_exact
        && !verify_failed.load(Ordering::Relaxed)
        && final_candidates.len() >= 64
        && desired_workers >= 2
        && let Ok(fmt_mode) =
            parallel_render_separator(&plan, &repo, final_candidates.len(), true, is_fifo)
        && let Some(code) = stream_render(
            git_bin,
            &plan,
            &final_candidates,
            fmt_mode,
            desired_workers,
            true,
            is_fifo,
        )
    {
        report_executed_route("accelerated-log (parallel-render)");
        return code;
    }

    let shortlog_max = if cfg!(windows) { 512 } else { 1024 };
    if plan.is_shortlog() && final_candidates.len() > shortlog_max {
        report_executed_route("guarded-passthrough (large-shortlog)");
        return run_git_supervised(git_bin, raw_args, None);
    }

    report_executed_route("accelerated-log");
    let verified_ps = path_set.is_some() || (verified_graph_revs && range_path_set.is_some());
    if !plan.is_log() {
        if final_candidates.is_empty() {
            if (walk_had_commits || verified_ps || verified_graph_revs)
                && (plan.pathspecs.is_empty() || (plan.had_dashdash && compiled_ps_ok))
            {
                return run_git_supervised_with_fallback(
                    git_bin,
                    &build_zero_walk_validation_argv(&plan, &head_oid),
                    Some(b""),
                    Some(raw_args),
                );
            }
            return run_git_supervised(git_bin, raw_args, None);
        }
        if plan.is_shortlog() {
            return run_git_supervised_with_fallback(
                git_bin,
                &build_shortlog_render_argv(&plan, &final_candidates, render_skip),
                Some(b""),
                Some(raw_args),
            );
        }
        return run_git_supervised_with_fallback(
            git_bin,
            &build_render_argv(&plan, false, render_skip),
            Some(&serialize_oids_hex_lines(&final_candidates)),
            Some(raw_args),
        );
    }

    if final_candidates.is_empty() {
        if (walk_had_commits || verified_ps || verified_graph_revs)
            && can_skip_zero_hit_git_probe(&plan, &repo, verified_ps, verified_graph_revs)
        {
            let setup_probe = fallback_probe_oid.as_ref().or(Some(&head_oid));
            if git_accepts_setup_silently(git_bin, &plan, &repo, setup_probe) {
                if !std::io::stdout().is_terminal() {
                    tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
                    return 0;
                }
                if walk_had_commits
                    && (plan.pathspecs.is_empty() || (plan.had_dashdash && compiled_ps_ok))
                {
                    tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
                    return run_git_supervised_with_fallback(
                        git_bin,
                        &build_zero_walk_validation_argv(&plan, &head_oid),
                        None,
                        Some(raw_args),
                    );
                }
            } else if !plan.pathspecs.is_empty() {
                return run_git_supervised(git_bin, raw_args, None);
            }
        }
        if walk_had_commits
            && plan.has_pickaxe
            && !plan.has_active_diff_filter()
            && (plan.pathspecs.is_empty() || (plan.had_dashdash && compiled_ps_ok))
            && let Some(probe_oid) = fallback_probe_oid
        {
            let probe_skip = usize::from(had_render_skip);
            return run_git_supervised_with_fallback(
                git_bin,
                &build_single_oid_render_argv(&plan, &probe_oid, probe_skip),
                None,
                Some(raw_args),
            );
        }
        if !walk_had_commits || !plan.pathspecs.is_empty() || std::io::stdout().is_terminal() {
            return run_git_supervised(git_bin, raw_args, None);
        }
        return run_git_supervised_with_fallback(
            git_bin,
            &build_zero_walk_validation_argv(&plan, &head_oid),
            Some(b""),
            Some(raw_args),
        );
    }

    let rc = run_git_supervised_with_fallback(
        git_bin,
        &build_render_argv(&plan, false, render_skip),
        Some(&serialize_oids_hex_lines(&final_candidates)),
        Some(raw_args),
    );
    if rc == 0
        && let Some(ref wb) = split_warn_bytes
    {
        emit_stderr_warn(wb);
    }
    rc
}

struct WalkOutcome {
    candidates: Vec<Oid20>,
    fallback_probe_oid: Option<Oid20>,
    walk_had_commits: bool,
    cand_words: usize,
    total_words: usize,
    pruned_by_index: bool,
    repo_flags: u32,
    stage1_walk_ran: bool,
    warn_only_oids: Vec<Oid20>,
    any_real_rename_heavy: bool,
}

fn walk_and_filter(
    git_bin: &Path,
    repo: &RepoContext,
    plan: &LogPlan,
    mapped: Option<MappedIndex>,
    spec: &FilterSpec<'_>,
) -> Option<WalkOutcome> {
    let walked = run_stage1_walk(git_bin, plan)?;
    let had = !walked.is_empty();
    match mapped.and_then(|m| ensure_oids_indexed(repo, m, &walked)) {
        Some(m) => {
            let (filtered, cw) =
                m.filter_walked_oids(&walked, spec.needle, spec.include_merges, spec.icase_regex);
            let probe = filtered
                .is_empty()
                .then(|| {
                    m.cheapest_non_matching_oid_in_slice(
                        &walked,
                        spec.needle,
                        spec.include_merges,
                        spec.icase_regex,
                    )
                })
                .flatten();
            Some(WalkOutcome {
                candidates: filtered,
                fallback_probe_oid: probe,
                walk_had_commits: had,
                cand_words: cw,
                total_words: m.total_words(),
                pruned_by_index: true,
                repo_flags: m.repo_flags,
                stage1_walk_ran: true,
                warn_only_oids: Vec::new(),
                any_real_rename_heavy: false,
            })
        }
        None => {
            let w = walked.len().saturating_mul(64);
            let fb = walked.last().copied();
            Some(WalkOutcome {
                candidates: walked,
                fallback_probe_oid: fb,
                walk_had_commits: had,
                cand_words: w,
                total_words: w,
                pruned_by_index: false,
                repo_flags: 0,
                stage1_walk_ran: true,
                warn_only_oids: Vec::new(),
                any_real_rename_heavy: false,
            })
        }
    }
}

fn choose_render_workers(
    n_cands: usize,
    cand_words: usize,
    total_words: usize,
    pruned_by_index: bool,
    has_path_filter: bool,
    cpus: usize,
) -> usize {
    if !pruned_by_index || n_cands < 64 || cpus < 2 || total_words == 0 {
        return 1;
    }
    if has_path_filter {
        return if n_cands >= 512 { 2 } else { 1 };
    }
    let max_w = cpus.clamp(2, 8);
    if total_words < 65_536 || cand_words.saturating_mul(100) < total_words.saturating_mul(50) {
        (n_cands / 48).clamp(2, max_w)
    } else if cand_words.saturating_mul(100) < total_words.saturating_mul(85) && n_cands >= 96 {
        2
    } else {
        1
    }
}

fn is_strict_allowed_render_arg(b: &[u8]) -> bool {
    if matches!(
        b,
        b"--oneline"
            | b"-p"
            | b"-u"
            | b"--patch"
            | b"-s"
            | b"--no-patch"
            | b"--stat"
            | b"--numstat"
            | b"--shortstat"
            | b"--raw"
            | b"--summary"
            | b"--compact-summary"
            | b"--name-only"
            | b"--name-status"
            | b"--no-renames"
            | b"-M"
            | b"-C"
            | b"--find-renames"
            | b"--find-copies"
            | b"--find-copies-harder"
            | b"--no-color"
            | b"--color"
            | b"--no-decorate"
            | b"--decorate"
            | b"--abbrev-commit"
            | b"--no-abbrev-commit"
            | b"--full-index"
            | b"-z"
            | b"-a"
            | b"--text"
            | b"--full-diff"
            | b"-R"
            | b"-D"
            | b"--irreversible-delete"
            | b"--patience"
            | b"--minimal"
            | b"--histogram"
    ) {
        return true;
    }
    if let Some(d) = b
        .strip_prefix(b"-U")
        .or_else(|| b.strip_prefix(b"--unified="))
        .or_else(|| b.strip_prefix(b"--inter-hunk-context="))
    {
        return !d.is_empty() && d.len() <= 6 && d.iter().all(u8::is_ascii_digit);
    }
    if let Some(fmt) = b
        .strip_prefix(b"--format=")
        .or_else(|| b.strip_prefix(b"--pretty="))
    {
        return cli::is_known_safe_pretty_name(fmt) || fmt.contains(&b'%');
    }
    false
}

fn append_setup_key_prefix(
    raw_key: &mut Vec<u8>,
    git_bin: &Path,
    repo: &RepoContext,
    include_locale: bool,
) {
    let wt_root = repo.worktree_root.as_deref().unwrap_or(&repo.work_base);
    raw_key.extend_from_slice(&repo.cfg.config_hash.to_le_bytes());
    raw_key.extend_from_slice(git_bin.as_os_str().as_encoded_bytes());
    raw_key.push(0);
    let push_stamp = |buf: &mut Vec<u8>, p: &Path| match fs::metadata(p) {
        Ok(m) => {
            buf.push(1);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                buf.extend_from_slice(&m.dev().to_le_bytes());
                buf.extend_from_slice(&m.ino().to_le_bytes());
                buf.extend_from_slice(&m.len().to_le_bytes());
                buf.extend_from_slice(&m.mtime().to_le_bytes());
                buf.extend_from_slice(&m.mtime_nsec().to_le_bytes());
            }
            #[cfg(not(unix))]
            {
                buf.extend_from_slice(&m.len().to_le_bytes());
                let ns = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                buf.extend_from_slice(&ns.to_le_bytes());
            }
        }
        Err(_) => buf.push(0),
    };
    push_stamp(raw_key, git_bin);
    raw_key.extend_from_slice(repo.common_git_dir.as_os_str().as_encoded_bytes());
    raw_key.push(0);
    raw_key.extend_from_slice(repo.git_dir.as_os_str().as_encoded_bytes());
    raw_key.push(0);
    raw_key.extend_from_slice(wt_root.as_os_str().as_encoded_bytes());
    raw_key.push(0);

    let mut vars: Vec<_> = env::vars_os()
        .filter(|(k, _)| {
            let kb = k.as_encoded_bytes();
            (kb.starts_with(b"GIT_")
                && kb != b"GIT_PAGER"
                && !kb.starts_with(b"GIT_AUTHOR_")
                && !kb.starts_with(b"GIT_COMMITTER_"))
                || matches!(
                    kb,
                    b"HOME" | b"USERPROFILE" | b"XDG_CONFIG_HOME" | b"LOCALAPPDATA"
                )
                || (include_locale
                    && matches!(kb, b"LC_ALL" | b"LC_MESSAGES" | b"LANG" | b"LANGUAGE"))
        })
        .collect();
    vars.sort_unstable();
    for (k, v) in vars {
        raw_key.extend_from_slice(k.as_encoded_bytes());
        raw_key.push(b'=');
        raw_key.extend_from_slice(v.as_encoded_bytes());
        raw_key.push(0);
    }

    let user_cfg = env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| user_home_dir().map(|d| d.join(".config")))
        .unwrap_or_default();
    for p in [
        repo.common_git_dir.join("info/attributes"),
        repo.git_dir.join("info/attributes"),
        repo.common_git_dir.join("info/grafts"),
        wt_root.join(".gitattributes"),
        wt_root.join(".mailmap"),
        user_cfg.join("git/attributes"),
    ] {
        push_stamp(raw_key, &p);
    }
    repo.for_each_nested_gitattributes_bounded(|nested_p| {
        raw_key.extend_from_slice(nested_p.as_os_str().as_encoded_bytes());
        raw_key.push(0);
        push_stamp(raw_key, nested_p);
    });
    if let Some(ref af) = repo.cfg.attributes_file {
        let resolved_af = if af.is_absolute() {
            af.clone()
        } else {
            repo.work_base.join(af)
        };
        push_stamp(raw_key, &resolved_af);
    }
    if let Some(ref mf) = repo.cfg.mailmap_file {
        let resolved_mf = if mf.is_absolute() {
            mf.clone()
        } else {
            repo.work_base.join(mf)
        };
        push_stamp(raw_key, &resolved_mf);
    }
    raw_key.extend_from_slice(
        &(odb::count_usable_object_dirs(&repo.common_git_dir) as u64).to_le_bytes(),
    );
}

fn append_normalized_setup_args(
    raw_key: &mut Vec<u8>,
    args: &[OsString],
    flags_only: bool,
    sep: u8,
) {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        let b = a.as_encoded_bytes();
        if b == b"-S" || b == b"-G" {
            let _ = iter.next();
            raw_key.extend_from_slice(b);
        } else if b.starts_with(b"-S") || b.starts_with(b"-G") {
            raw_key.extend_from_slice(&b[..2]);
        } else if matches!(
            b,
            b"-n" | b"--max-count" | b"--skip" | b"--grep" | b"--author" | b"--committer"
        ) {
            let _ = iter.next();
            raw_key.extend_from_slice(b);
        } else if b.starts_with(b"--max-count=")
            || b.starts_with(b"--skip=")
            || b.starts_with(b"--grep=")
            || b.starts_with(b"--author=")
            || b.starts_with(b"--committer=")
        {
            let eq = b.iter().position(|&c| c == b'=').unwrap();
            raw_key.extend_from_slice(&b[..=eq]);
        } else if b
            .strip_prefix(b"-n")
            .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || (b.starts_with(b"-") && b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit))
        {
            raw_key.extend_from_slice(b"-n");
        } else if !flags_only || b.starts_with(b"-") {
            raw_key.extend_from_slice(b);
        } else {
            continue;
        }
        raw_key.push(sep);
    }
}

fn lookup_or_populate_rename_warns(
    git_bin: &Path,
    plan: &LogPlan,
    repo: &RepoContext,
    warn_only_oids: &[Oid20],
) -> Option<Vec<u8>> {
    const SLOTS: u64 = 256;
    const SLOT_BYTES: usize = 1024;
    const MAX_WARN_LEN: usize = SLOT_BYTES - 18;

    if warn_only_oids.is_empty() || warn_only_oids.len() > 64 {
        return None;
    }
    let table = cache_root_dir()?.join("rename-warns");
    let secret = cache_secret_for_file(&table)?;

    let mut raw_key = Vec::with_capacity(512 + warn_only_oids.len() * 20);
    append_setup_key_prefix(&mut raw_key, git_bin, repo, true);
    append_normalized_setup_args(&mut raw_key, &plan.render_args, false, 0xff);
    raw_key.extend_from_slice(&(warn_only_oids.len() as u32).to_le_bytes());
    for oid in warn_only_oids {
        raw_key.extend_from_slice(oid);
    }

    let key = keyed_fast_hash64(&secret, &raw_key) | 1;
    let at = (key % SLOTS) * (SLOT_BYTES as u64);
    let slot_mac = |k: u64, msg: &[u8]| -> u64 {
        let mh = keyed_fast_hash64(&secret, msg);
        let mut tag_in = [0u8; 18];
        tag_in[0..8].copy_from_slice(&k.to_le_bytes());
        tag_in[8..10].copy_from_slice(&(msg.len() as u16).to_le_bytes());
        tag_in[10..18].copy_from_slice(&mh.to_le_bytes());
        siphash24_keyed(&secret, &tag_in)
    };

    let mut slot = [0u8; SLOT_BYTES];
    if let Some(f) = open_private_ro(&table)
        && read_exact_at_file(&f, &mut slot, at).is_ok()
        && le_u64(&slot, 0) == key
    {
        let stored_mac = le_u64(&slot, 8);
        let len = le_u16(&slot, 16) as usize;
        if len <= MAX_WARN_LEN {
            let msg = &slot[18..18 + len];
            if slot_mac(key, msg) == stored_mac {
                return Some(msg.to_vec());
            }
        }
    }

    let mut whole_repo = plan.clone();
    whole_repo.pathspecs.clear();
    let argv = build_render_argv(&whole_repo, false, 0);
    let mut child = spawn_piped_git(git_bin, false, &argv).ok()?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(&serialize_oids_hex_lines(warn_only_oids));
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() || !out.stdout.is_empty() || out.stderr.len() > MAX_WARN_LEN {
        return None;
    }
    if table
        .parent()
        .is_some_and(|d| create_private_dir_all(d).is_ok())
        && let Ok(f) = open_private_rw(&table, false)
    {
        let mut new_slot = [0u8; SLOT_BYTES];
        let mac = slot_mac(key, &out.stderr);
        new_slot[0..8].copy_from_slice(&key.to_le_bytes());
        new_slot[8..16].copy_from_slice(&mac.to_le_bytes());
        new_slot[16..18].copy_from_slice(&(out.stderr.len() as u16).to_le_bytes());
        new_slot[18..18 + out.stderr.len()].copy_from_slice(&out.stderr);
        let _ = write_all_at_file(&f, &new_slot, at);
    }
    Some(out.stderr)
}

fn git_accepts_setup_silently(
    git_bin: &Path,
    plan: &LogPlan,
    repo: &RepoContext,
    probe_oid: Option<&Oid20>,
) -> bool {
    const SLOTS: u64 = 4096;

    let Some(table) = cache_root_dir().map(|d| d.join("quiet-setups")) else {
        return false;
    };
    let Some(secret) = cache_secret_for_file(&table) else {
        return false;
    };

    let mut raw_key = Vec::with_capacity(512);
    append_setup_key_prefix(&mut raw_key, git_bin, repo, false);
    append_normalized_setup_args(&mut raw_key, &plan.render_args, false, 0xff);
    append_normalized_setup_args(&mut raw_key, &plan.walk_args, true, 0xfe);

    let key = keyed_fast_hash64(&secret, &raw_key) | 1;
    let at = (key % SLOTS) * 8;
    let mut seen = [0u8; 8];
    if let Some(f) = open_private_ro(&table)
        && read_exact_at_file(&f, &mut seen, at).is_ok()
        && u64::from_le_bytes(seen) == key
    {
        return true;
    }

    let Some(probe_oid) = probe_oid else {
        return false;
    };
    let mut whole_repo = plan.clone();
    whole_repo.pathspecs.clear();
    let argv = build_render_argv(&whole_repo, false, 0);
    let Ok(mut child) = spawn_piped_git(git_bin, false, &argv) else {
        return false;
    };
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(&serialize_oids_hex_lines(&[*probe_oid]));
    }
    let silent = child
        .wait_with_output()
        .is_ok_and(|o| o.status.success() && o.stderr.is_empty());
    if silent
        && table
            .parent()
            .is_some_and(|d| create_private_dir_all(d).is_ok())
        && let Ok(f) = open_private_rw(&table, false)
    {
        let _ = write_all_at_file(&f, &key.to_le_bytes(), at);
    }
    silent
}

fn strip_meta_walk_args(walk_args: &[OsString], strip_skip: bool) -> Vec<OsString> {
    let mut out = Vec::with_capacity(walk_args.len());
    let mut i = 0usize;
    while i < walk_args.len() {
        let b = walk_args[i].as_encoded_bytes();
        if matches!(
            b,
            b"--grep"
                | b"--author"
                | b"--committer"
                | b"--since"
                | b"--after"
                | b"--until"
                | b"--before"
                | b"--max-age"
                | b"--min-age"
        ) || (strip_skip && b == b"--skip")
        {
            i += 2;
            continue;
        }
        if matches!(
            b,
            b"-i"
                | b"--regexp-ignore-case"
                | b"--all-match"
                | b"--invert-grep"
                | b"-F"
                | b"--fixed-strings"
                | b"-E"
                | b"--extended-regexp"
                | b"-P"
                | b"--perl-regexp"
                | b"--basic-regexp"
                | b"--mailmap"
                | b"--no-mailmap"
                | b"--use-mailmap"
                | b"--no-use-mailmap"
                | b"--no-notes"
                | b"--merges"
                | b"--follow"
                | b"--count"
        ) || b.starts_with(b"--grep=")
            || b.starts_with(b"--author=")
            || b.starts_with(b"--committer=")
            || b.starts_with(b"--since=")
            || b.starts_with(b"--after=")
            || b.starts_with(b"--until=")
            || b.starts_with(b"--before=")
            || b.starts_with(b"--max-age=")
            || b.starts_with(b"--min-age=")
            || (strip_skip && b.starts_with(b"--skip="))
        {
            i += 1;
            continue;
        }
        out.push(walk_args[i].clone());
        i += 1;
    }
    out
}

fn can_skip_zero_hit_git_probe(
    plan: &LogPlan,
    repo: &RepoContext,
    verified_path_set: bool,
    verified_graph_revs: bool,
) -> bool {
    let effective_config_merge = repo.cfg.config_merge_diff && !plan.explicit_no_diff_merges;
    if !repo.is_trusted_same_owner_worktree()
        || effective_config_merge
        || (plan.has_pickaxe && (plan.needle.is_empty() || plan.needle.contains(&0)))
        || plan.has_ignore_diff_flags
        || plan.has_since_bound
        || plan.has_until_bound
        || plan.uses_custom_pretty_alias
        || !global_args_safe_for_quiet_setup(&plan.global_args)
        || (!plan.pathspecs.is_empty() && (!plan.had_dashdash || !verified_path_set))
        || plan.pathspecs.iter().any(|p| {
            let b = p.as_encoded_bytes();
            b.is_empty() || b.starts_with(b":")
        })
        || any_git_trace_enabled()
    {
        return false;
    }
    let mut has_name_only = false;
    let mut has_name_status = false;
    let mut i = 0usize;
    while i < plan.render_args.len() {
        let b = plan.render_args[i].as_encoded_bytes();
        if matches!(
            b,
            b"-S" | b"-G" | b"--grep" | b"--author" | b"--committer" | b"--diff-filter"
        ) {
            i += 2;
            continue;
        }
        if ((b.starts_with(b"-S") || b.starts_with(b"-G")) && b.len() > 2)
            || b.starts_with(b"--grep=")
            || b.starts_with(b"--author=")
            || b.starts_with(b"--committer=")
            || b.starts_with(b"--diff-filter=")
        {
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"--pickaxe-regex"
                | b"--pickaxe-all"
                | b"-i"
                | b"--regexp-ignore-case"
                | b"-F"
                | b"--fixed-strings"
                | b"-E"
                | b"--extended-regexp"
                | b"--basic-regexp"
                | b"--all-match"
                | b"--invert-grep"
                | b"--no-merges"
                | b"--merges"
                | b"--first-parent"
                | b"--no-notes"
                | b"--no-mailmap"
                | b"--no-use-mailmap"
                | b"--mailmap"
                | b"--use-mailmap"
        ) {
            i += 1;
            continue;
        }
        if !is_strict_allowed_render_arg(b) {
            return false;
        }
        has_name_only |= b == b"--name-only";
        has_name_status |= b == b"--name-status";
        i += 1;
    }
    if has_name_only && has_name_status {
        return false;
    }
    if !verified_graph_revs
        && !strip_meta_walk_args(
            &plan.walk_args,
            plan.in_memory_skip() > 0 || plan.skip_count == Some(0),
        )
        .iter()
        .all(|a| {
            let b = a.as_encoded_bytes();
            matches!(
                b,
                b"HEAD" | b"--reverse" | b"--first-parent" | b"--no-merges"
            )
        })
    {
        return false;
    }
    let eff_grep_mode = plan.effective_grep_mode(&repo.cfg);
    if plan.has_pickaxe && plan.pickaxe_kind.is_regex() {
        if !plan.needle.is_ascii() && plan.needle.contains(&b'[') {
            return false;
        }
        if !is_valid_posix_ere(&plan.needle, plan.ignore_case) {
            return false;
        }
    }
    if eff_grep_mode == 4 {
        return !plan.has_meta_patterns();
    }
    if plan.has_meta_patterns() {
        let is_fixed = eff_grep_mode == 3;
        let is_ext = eff_grep_mode == 2;
        let meta_icase = plan.ignore_case || (plan.is_log() && repo.cfg.grep_icase);
        for pat in plan
            .grep_patterns
            .iter()
            .chain(plan.author_patterns.iter())
            .chain(plan.committer_patterns.iter())
        {
            if pat.contains(&0) {
                return false;
            }
            if is_fixed && pat.windows(2).any(|w| w == b"\\E") {
                return false;
            }
            if !is_fixed && !pat.is_empty() {
                if pat.contains(&b'\n') || (!pat.is_ascii() && pat.contains(&b'[')) {
                    return false;
                }
                if !is_valid_posix_regex(pat, is_ext, meta_icase) {
                    return false;
                }
            }
        }
    }
    true
}
