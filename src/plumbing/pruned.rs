//! `ZGITIDX1` DAG & Bloom pruning accelerators (`merge-base`, `tag`/`branch`/`for-each-ref`
//! reachability filters, `last-modified`, `diff`/`diff-tree` pickaxe, `blame`, `log -L`, and
//! multi-revision `git grep`).

use std::{
    env,
    ffi::OsString,
    io::{IsTerminal, Write},
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    cli,
    guard::{
        reset_sigpipe_default, run_empty_tree_diff_singleflight, run_git_supervised_with_fallback,
        scrub_internal_zgit_env,
    },
    index::{self, PathSet, RepoContext},
    needle::{
        NeedlePlan, PickaxeKind, compile_needle, compile_snapshot_grep_pattern,
        disjunct_needle_plans,
    },
    odb::{self, Oid20, hex_oid, serialize_oids_hex_lines},
    regex_valid::is_valid_posix_ere,
    stats,
    tools::{self, report_executed_route},
};

use super::{
    ReadonlySplit, default_paginate_on_tty, emit_accel_raw_or_fallback, explicit_paginate_on_tty,
    resolve_p0_jump_revs, rev_may_name_a_file, verify_clean_worktree_matches_commit_file,
    verify_start_commit_regular_file,
};

pub(super) fn try_accel_merge_base(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c || explicit_paginate_on_tty(&sp.global_args) {
        return None;
    }
    let mut is_anc = false;
    let mut want_all = false;
    let mut revs: Vec<&str> = Vec::with_capacity(2);
    for a in sp.rest {
        let b = a.as_encoded_bytes();
        if b == b"--is-ancestor" {
            is_anc = true;
        } else if matches!(b, b"-a" | b"--all") {
            want_all = true;
        } else if b.starts_with(b"-") {
            return None;
        } else {
            revs.push(std::str::from_utf8(b).ok()?);
        }
    }
    if revs.len() != 2 || (is_anc && want_all) {
        return None;
    }
    let repo = RepoContext::resolve(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        sp.gd_ov.as_ref(),
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.index_off
        || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    let Some(mapped) = repo.open_any_valid_index(git_bin) else {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        return None;
    };
    let c1 = mapped.resolve_rev_cid(&repo, revs[0])?;
    let c2 = mapped.resolve_rev_cid(&repo, revs[1])?;
    if is_anc {
        let ok = mapped.is_ancestor(c1, c2)?;
        tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
        report_executed_route("accelerated-log");
        return Some(if ok { 0 } else { 1 });
    }
    let bases = mapped.merge_bases(c1, c2, want_all)?;
    if bases.is_empty() {
        tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
        report_executed_route("accelerated-log");
        return Some(1);
    }
    emit_accel_raw_or_fallback(&serialize_oids_hex_lines(&bases))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RefSubcmd {
    Tag,
    Branch,
    ForEachRef,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefFilterOp {
    Contains,
    NoContains,
    Merged,
    NoMerged,
}

pub(super) fn try_accel_ref_filter(
    git_bin: &Path,
    raw_args: &[OsString],
    kind: RefSubcmd,
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    if sp.saw_dash_c {
        return None;
    }
    let is_tag = kind == RefSubcmd::Tag;
    let is_branch = kind == RefSubcmd::Branch;
    let is_fer = kind == RefSubcmd::ForEachRef;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BranchScope {
        Local,
        Remotes,
        All,
    }

    let mut filter_op: Option<(RefFilterOp, &str)> = None;
    let mut other_flags: Vec<OsString> = Vec::new();
    let mut patterns: Vec<OsString> = Vec::new();
    let mut branch_scope = BranchScope::Local;
    let mut has_sort_or_fmt = false;
    let mut quote_style_count = 0u8;
    let mut branch_col_opt: Option<bool> = None;
    let mut branch_saw_verbose = false;
    let mut after_dd = false;
    let mut i = 0usize;
    while i < sp.rest.len() {
        let b = sp.rest[i].as_encoded_bytes();
        if after_dd {
            patterns.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        if b == b"--" {
            after_dd = true;
            i += 1;
            continue;
        }
        let two_tok_op = match b {
            b"--contains" => Some(RefFilterOp::Contains),
            b"--no-contains" => Some(RefFilterOp::NoContains),
            b"--merged" => Some(RefFilterOp::Merged),
            b"--no-merged" => Some(RefFilterOp::NoMerged),
            _ => None,
        };
        if let Some(op) = two_tok_op {
            if filter_op.is_some() {
                return None;
            }
            if let Some(nxt) = sp.rest.get(i + 1) {
                let nb = nxt.as_encoded_bytes();
                if nb == b"--" {
                    filter_op = Some((op, "HEAD"));
                    i += 1;
                } else if !nb.starts_with(b"-") && !nb.is_empty() {
                    filter_op = Some((op, std::str::from_utf8(nb).ok()?));
                    i += 2;
                } else {
                    // Option immediately after `--contains` (e.g. `--contains -l`): Git's
                    // `PARSE_OPT_LASTARG_DEFAULT` consumes `-l` as the commit name and errors out.
                    return None;
                }
            } else {
                filter_op = Some((op, "HEAD"));
                i += 1;
            }
            continue;
        }
        let eq_op = b
            .strip_prefix(b"--contains=")
            .map(|v| (RefFilterOp::Contains, v))
            .or_else(|| {
                b.strip_prefix(b"--no-contains=")
                    .map(|v| (RefFilterOp::NoContains, v))
            })
            .or_else(|| {
                b.strip_prefix(b"--merged=")
                    .map(|v| (RefFilterOp::Merged, v))
            })
            .or_else(|| {
                b.strip_prefix(b"--no-merged=")
                    .map(|v| (RefFilterOp::NoMerged, v))
            });
        if let Some((op, val)) = eq_op {
            if filter_op.is_some() || val.is_empty() {
                return None;
            }
            let rev = std::str::from_utf8(val).ok()?;
            filter_op = Some((op, rev));
            i += 1;
            continue;
        }
        if !b.starts_with(b"-") {
            patterns.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        if matches!(b, b"--sort" | b"--format") {
            has_sort_or_fmt = true;
            let v = sp.rest.get(i + 1)?.clone();
            other_flags.push(sp.rest[i].clone());
            other_flags.push(v);
            i += 2;
            continue;
        }
        if b.starts_with(b"--sort=") || b.starts_with(b"--format=") {
            has_sort_or_fmt = true;
            other_flags.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        if is_fer && b == b"--count" {
            let v = sp.rest.get(i + 1)?;
            let vb = v.as_encoded_bytes();
            if std::str::from_utf8(vb)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .is_none_or(|n| n < 0)
            {
                return None;
            }
            other_flags.push(sp.rest[i].clone());
            other_flags.push(v.clone());
            i += 2;
            continue;
        }
        if is_fer && let Some(cv) = b.strip_prefix(b"--count=") {
            if std::str::from_utf8(cv)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .is_none_or(|n| n < 0)
            {
                return None;
            }
            other_flags.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        if let Some(col_v) = b.strip_prefix(b"--color=") {
            if !matches!(col_v, b"always" | b"auto" | b"never") {
                return None;
            }
            other_flags.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        let valid_flag = if is_tag {
            matches!(
                b,
                b"-l" | b"--list" | b"--color" | b"--no-color" | b"--column" | b"--no-column"
            )
        } else if is_branch {
            if matches!(b, b"-r" | b"--remotes") {
                branch_scope = BranchScope::Remotes;
            } else if matches!(b, b"-a" | b"--all") {
                branch_scope = BranchScope::All;
            }
            if b == b"--column" {
                branch_col_opt = Some(true);
            } else if b == b"--no-column" {
                branch_col_opt = Some(false);
            } else if matches!(b, b"-v" | b"-vv" | b"--verbose") {
                branch_saw_verbose = true;
            }
            matches!(
                b,
                b"-l"
                    | b"--list"
                    | b"-r"
                    | b"--remotes"
                    | b"-a"
                    | b"--all"
                    | b"-v"
                    | b"-vv"
                    | b"--verbose"
                    | b"--abbrev"
                    | b"--no-abbrev"
                    | b"--color"
                    | b"--no-color"
                    | b"--column"
                    | b"--no-column"
            ) || b
                .strip_prefix(b"--abbrev=")
                .is_some_and(|d| !d.is_empty() && d.len() <= 6 && d.iter().all(u8::is_ascii_digit))
        } else {
            if matches!(
                b,
                b"-s" | b"--shell" | b"-p" | b"--perl" | b"--python" | b"--tcl"
            ) {
                quote_style_count = quote_style_count.saturating_add(1);
                if quote_style_count > 1 {
                    return None;
                }
            }
            matches!(
                b,
                b"-s"
                    | b"--shell"
                    | b"-p"
                    | b"--perl"
                    | b"--python"
                    | b"--tcl"
                    | b"--color"
                    | b"--no-color"
            )
        };
        if !valid_flag || (branch_col_opt == Some(true) && branch_saw_verbose) {
            return None;
        }
        other_flags.push(sp.rest[i].clone());
        i += 1;
    }
    let (op, target_str) = filter_op?;
    let repo = RepoContext::resolve(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        sp.gd_ov.as_ref(),
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.index_off
        || repo.cfg.is_reftable
        || repo.has_ambiguous_head_ref()
        || (is_branch
            && branch_saw_verbose
            && branch_col_opt.unwrap_or_else(|| repo.cfg.effective_branch_column()))
    {
        return None;
    }
    if is_fer
        && repo.git_dir != repo.common_git_dir
        && ["refs/bisect", "refs/rewritten", "refs/worktree"]
            .iter()
            .any(|s| repo.git_dir.join(s).exists())
    {
        return None;
    }
    if is_branch && matches!(branch_scope, BranchScope::Local | BranchScope::All) {
        // When `HEAD` is detached or a rebase/bisect is active, `git branch` synthesizes a
        // pseudo-entry `* (HEAD detached at ...)` not backed by `refs/heads/*`; defer to stock `git`.
        let on_local_branch = repo
            .read_head_symref_target()
            .ok()
            .flatten()
            .is_some_and(|t| t.starts_with("refs/heads/"));
        if !on_local_branch
            || repo.git_dir.join("rebase-merge").exists()
            || repo.git_dir.join("rebase-apply").exists()
            || repo.git_dir.join("BISECT_START").exists()
        {
            return None;
        }
    }
    let Some(mapped) = repo.open_any_valid_index(git_bin) else {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        return None;
    };
    let target_cid = mapped.resolve_rev_cid(&repo, target_str)?;

    let mut all_refs: Vec<(String, Oid20)> = Vec::new();
    if is_tag {
        all_refs.extend(repo.list_refs_strict("refs/tags/")?);
    } else if is_branch {
        if matches!(branch_scope, BranchScope::Local | BranchScope::All) {
            all_refs.extend(repo.list_refs_strict("refs/heads/")?);
        }
        if matches!(branch_scope, BranchScope::Remotes | BranchScope::All) {
            all_refs.extend(repo.list_refs_strict("refs/remotes/")?);
        }
    } else if patterns.is_empty() {
        all_refs.extend(repo.list_refs_strict("refs/")?);
    } else {
        let mut norm_pats: Vec<(&str, String)> = Vec::with_capacity(patterns.len());
        for p in &patterns {
            let ps = p.to_str()?;
            if ps.contains(['*', '?', '[', '\\']) || !ps.starts_with("refs/") {
                return None;
            }
            let slash = if ps.ends_with('/') {
                ps.to_string()
            } else {
                format!("{ps}/")
            };
            norm_pats.push((ps, slash));
        }
        if norm_pats.len() == 1 && norm_pats[0].0.ends_with('/') {
            all_refs.extend(repo.list_refs_strict(norm_pats[0].0)?);
        } else {
            let scan_prefix = if norm_pats.len() == 1 {
                norm_pats[0]
                    .0
                    .rsplit_once('/')
                    .map(|(p, _)| format!("{p}/"))
                    .unwrap_or_else(|| "refs/".to_string())
            } else {
                "refs/".to_string()
            };
            for (r, oid) in repo.list_refs_strict(&scan_prefix)? {
                if norm_pats
                    .iter()
                    .any(|(exact, pref)| r == *exact || r.starts_with(pref.as_str()))
                {
                    all_refs.push((r, oid));
                }
            }
        }
    }

    let mut tip_cids = Vec::with_capacity(all_refs.len());
    let mut odb_opt: Option<odb::GitOdb> = None;
    for (full_name, oid) in &all_refs {
        if let Some(cid) = mapped.lookup_oid(oid) {
            tip_cids.push(cid);
        } else if full_name.starts_with("refs/tags/") {
            let odb = match &odb_opt {
                Some(o) => o,
                None => odb_opt.insert(odb::GitOdb::open_fast(&repo.common_git_dir)?),
            };
            let peeled = odb.peel_any_tag(oid)?;
            tip_cids.push(mapped.lookup_oid(&peeled)?);
        } else {
            return None;
        }
    }
    let raw_hits = match op {
        RefFilterOp::Contains | RefFilterOp::NoContains => {
            mapped.tips_containing_target(target_cid, &tip_cids)?
        }
        RefFilterOp::Merged | RefFilterOp::NoMerged => {
            mapped.tips_merged_into_target(target_cid, &tip_cids)?
        }
    };
    let invert = matches!(op, RefFilterOp::NoContains | RefFilterOp::NoMerged);
    let mut matched: Vec<&str> = Vec::new();
    for ((full_name, _), &raw_hit) in all_refs.iter().zip(raw_hits.iter()) {
        if raw_hit ^ invert {
            let label = if is_fer {
                full_name.as_str()
            } else if is_tag {
                full_name.strip_prefix("refs/tags/").unwrap_or(full_name)
            } else if let Some(h) = full_name.strip_prefix("refs/heads/") {
                h
            } else {
                full_name.strip_prefix("refs/remotes/").unwrap_or(full_name)
            };
            matched.push(label);
        }
    }
    let only_basic_list_flags = other_flags.iter().all(|f| {
        matches!(
            f.as_encoded_bytes(),
            b"-l" | b"--list" | b"-r" | b"--remotes" | b"-a" | b"--all" | b"--no-color"
        )
    });
    if matched.is_empty()
        && !has_sort_or_fmt
        && only_basic_list_flags
        && !(is_tag && repo.cfg.has_tag_sort)
        && !(is_branch && repo.cfg.has_branch_sort)
    {
        tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
        report_executed_route("accelerated-log");
        return Some(0);
    }
    if matched.is_empty() {
        return None;
    }
    if is_tag
        && patterns.is_empty()
        && !repo.cfg.has_tag_sort
        && !repo.cfg.effective_tag_column()
        && !std::io::stdout().is_terminal()
        && other_flags
            .iter()
            .all(|f| matches!(f.as_encoded_bytes(), b"-l" | b"--list"))
    {
        let mut buf = Vec::with_capacity(matched.len() * 24);
        for m in matched {
            buf.extend_from_slice(m.as_bytes());
            buf.push(b'\n');
        }
        return emit_accel_raw_or_fallback(&buf);
    }
    if is_fer
        && !std::io::stdout().is_terminal()
        && other_flags.len() == 1
        && other_flags[0].as_encoded_bytes() == b"--format=%(refname)"
    {
        let mut buf = Vec::with_capacity(matched.len() * 32);
        for m in matched {
            buf.extend_from_slice(m.as_bytes());
            buf.push(b'\n');
        }
        return emit_accel_raw_or_fallback(&buf);
    }
    let branch_no_ambig = if is_branch && branch_scope == BranchScope::All {
        let mut head_short = std::collections::HashSet::new();
        let mut ok = true;
        for (full, _) in &all_refs {
            if let Some(h) = full.strip_prefix("refs/heads/") {
                head_short.insert(h);
            }
        }
        for (full, _) in &all_refs {
            if let Some(rem) = full.strip_prefix("refs/remotes/")
                && head_short.contains(rem)
            {
                ok = false;
                break;
            }
        }
        ok
    } else {
        true
    };
    if (is_tag || (is_branch && branch_no_ambig))
        && patterns.is_empty()
        && (1..=256).contains(&matched.len())
        && matched.iter().all(|s| !s.contains(['*', '?', '[', '\\']))
    {
        let mut rewritten =
            Vec::with_capacity(sp.global_args.len() + other_flags.len() + matched.len() + 4);
        rewritten.extend(sp.global_args.iter().cloned());
        rewritten.push(OsString::from(if is_tag { "tag" } else { "branch" }));
        rewritten.extend(other_flags);
        rewritten.push(OsString::from("-l"));
        rewritten.push(OsString::from("--"));
        for m in matched {
            rewritten.push(OsString::from(m));
        }
        tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
        report_executed_route("accelerated-log");
        return Some(run_git_supervised_with_fallback(
            git_bin,
            &rewritten,
            None,
            Some(raw_args),
        ));
    }
    if is_fer
        && (1..=256).contains(&matched.len())
        && matched.iter().all(|s| !s.contains(['*', '?', '[', '\\']))
    {
        let mut rewritten =
            Vec::with_capacity(sp.global_args.len() + other_flags.len() + matched.len() + 3);
        rewritten.extend(sp.global_args.iter().cloned());
        rewritten.push(OsString::from("for-each-ref"));
        rewritten.extend(other_flags);
        rewritten.push(OsString::from("--"));
        for m in matched {
            rewritten.push(OsString::from(m));
        }
        tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
        report_executed_route("accelerated-log");
        return Some(run_git_supervised_with_fallback(
            git_bin,
            &rewritten,
            None,
            Some(raw_args),
        ));
    }
    None
}

pub(super) fn try_accel_last_modified(
    git_bin: &Path,
    raw_args: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    if sp.saw_dash_c || cli::has_unshareable_special_arg(sp.rest) {
        return None;
    }
    let dd_pos = sp.rest.iter().position(|a| a.as_encoded_bytes() == b"--");
    let (opt_part, post_dd) = match dd_pos {
        Some(p) => (&sp.rest[..p], &sp.rest[p + 1..]),
        None => (sp.rest, &[][..]),
    };
    let mut rev_rel_idx: Option<usize> = None;
    let mut has_show_trees = false;
    let mut i = 0usize;
    while i < opt_part.len() {
        let b = opt_part[i].as_encoded_bytes();
        if b == b"--max-depth" {
            let v = opt_part.get(i + 1)?.as_encoded_bytes();
            let valid = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .is_some();
            if !valid {
                return None;
            }
            i += 2;
            continue;
        }
        if let Some(dv) = b.strip_prefix(b"--max-depth=") {
            std::str::from_utf8(dv).ok()?.parse::<i32>().ok()?;
            i += 1;
            continue;
        }
        if matches!(b, b"-t" | b"--show-trees") {
            has_show_trees = true;
            i += 1;
            continue;
        }
        if b == b"--no-show-trees" {
            has_show_trees = false;
            i += 1;
            continue;
        }
        if matches!(b, b"-r" | b"--recursive" | b"--no-recursive" | b"-z") {
            i += 1;
            continue;
        }
        if b.starts_with(b"-") || rev_rel_idx.is_some() {
            return None;
        }
        rev_rel_idx = Some(i);
        i += 1;
    }

    if !has_show_trees
        && !post_dd.is_empty()
        && let Some(repo) = RepoContext::resolve(
            git_bin,
            &sp.global_args,
            &sp.cwd_ov,
            sp.gd_ov.as_ref(),
            &sp.cli_cfg,
        )
        && repo.is_trusted_same_owner_worktree()
        && !repo.cfg.passthrough_only
        && !repo.cfg.index_off
        && !repo.has_ambiguous_head_ref()
        && let Some(ps) = PathSet::compile_raw(&sp.global_args, post_dd, &repo)
    {
        if let Some(mapped) = repo.open_any_valid_index(git_bin) {
            let rev_s =
                rev_rel_idx.map(|ri| std::str::from_utf8(opt_part[ri].as_encoded_bytes()).ok());
            if !matches!(rev_s, Some(None))
                && let Some((stop_cid, start_cid, base_prefix)) =
                    resolve_p0_jump_revs(&mapped, &repo, rev_s.flatten())
            {
                let jumped_opt = match stop_cid {
                    Some(sc) => {
                        mapped.jump_untouched_p0_chain_before_stop(start_cid, Some(sc), &ps)
                    }
                    None => mapped.jump_untouched_p0_chain(start_cid, None, &ps),
                };
                if let Some(jumped_cid) = jumped_opt
                    && jumped_cid != start_cid
                {
                    let j_hex = hex_oid(&mapped.oid_at(jumped_cid));
                    let new_rev = match base_prefix {
                        Some(l_hex) => OsString::from(format!("{l_hex}..{j_hex}")),
                        None => OsString::from(j_hex.as_str()),
                    };
                    let mut rewritten = raw_args.to_vec();
                    match rev_rel_idx {
                        Some(ri) => rewritten[sp.sub_idx + 1 + ri] = new_rev,
                        None => {
                            let dd_abs = sp.sub_idx + 1 + dd_pos.unwrap();
                            rewritten.insert(dd_abs, new_rev);
                        }
                    }
                    tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
                    report_executed_route("accelerated-log");
                    return Some(run_empty_tree_diff_singleflight(git_bin, &rewritten));
                }
            }
        } else {
            index::maybe_spawn_background_autowarm(git_bin, &repo);
        }
    }

    report_executed_route("singleflight-diff");
    Some(run_empty_tree_diff_singleflight(git_bin, raw_args))
}

pub(super) fn try_accel_diff_pickaxe(
    git_bin: &Path,
    raw_args: &[OsString],
    sp: &ReadonlySplit<'_>,
    is_diff_tree: bool,
) -> Option<i32> {
    let dd_pos = sp.rest.iter().position(|a| a.as_encoded_bytes() == b"--");
    let (opt_part, post_dd) = match dd_pos {
        Some(p) => (&sp.rest[..p], &sp.rest[p + 1..]),
        None => (sp.rest, &[][..]),
    };

    let mut s_needle: Option<Vec<u8>> = None;
    let mut g_needle: Option<Vec<u8>> = None;
    let mut pickaxe_regex = false;
    let mut icase = false;
    let has_special_path = cli::has_unshareable_special_arg(sp.rest);
    let mut can_zero_exit = !sp.saw_dash_c && !std::io::stdout().is_terminal() && !has_special_path;
    let mut has_copy_flag = false;
    let mut copy_count: u8 = 0;
    let mut cli_no_renames = false;
    let mut has_break_rewrites = false;
    let mut shareable = !has_special_path;
    let mut has_recursive = !is_diff_tree;
    let mut revs: Vec<&str> = Vec::new();

    let is_valid_diff_filter_str = |df: &[u8]| -> bool {
        !df.is_empty()
            && df.iter().all(|&c| {
                matches!(
                    c.to_ascii_uppercase(),
                    b'A' | b'C' | b'D' | b'M' | b'R' | b'T' | b'U' | b'X' | b'B' | b'*'
                )
            })
    };
    let is_valid_break_rewrites = |d: &[u8]| -> bool {
        let valid_side = |s: &[u8]| -> bool {
            let core = s.strip_suffix(b"%").unwrap_or(s);
            core.len() <= 6 && core.iter().all(u8::is_ascii_digit)
        };
        if d.is_empty() {
            return false;
        }
        let mut parts = d.split(|&c| c == b'/');
        parts.next().is_some_and(valid_side)
            && parts.next().is_none_or(valid_side)
            && parts.next().is_none()
    };

    let mut excl_fmt_mask = 0u8;
    let mut i = 0usize;
    while i < opt_part.len() {
        let b = opt_part[i].as_encoded_bytes();
        if b == b"--stdin"
            || b.starts_with(b"--output")
            || b == b"--no-index"
            || b == b"--ext-diff"
            || b.starts_with(b"-O")
        {
            shareable = false;
            can_zero_exit = false;
            break;
        }
        if b == b"-S" || b == b"-G" {
            let v = opt_part.get(i + 1)?;
            if s_needle.is_some() || g_needle.is_some() {
                can_zero_exit = false;
            } else if b == b"-S" {
                s_needle = Some(v.as_encoded_bytes().to_vec());
            } else {
                g_needle = Some(v.as_encoded_bytes().to_vec());
            }
            i += 2;
            continue;
        }
        if (b.starts_with(b"-S") || b.starts_with(b"-G")) && b.len() > 2 {
            if s_needle.is_some() || g_needle.is_some() {
                can_zero_exit = false;
            } else if b[1] == b'S' {
                s_needle = Some(b[2..].to_vec());
            } else {
                g_needle = Some(b[2..].to_vec());
            }
            i += 1;
            continue;
        }
        if b == b"--diff-filter" {
            let Some(v) = opt_part.get(i + 1) else {
                can_zero_exit = false;
                break;
            };
            if !is_valid_diff_filter_str(v.as_encoded_bytes()) {
                can_zero_exit = false;
            }
            i += 2;
            continue;
        }
        if let Some(df) = b.strip_prefix(b"--diff-filter=") {
            if !is_valid_diff_filter_str(df) {
                can_zero_exit = false;
            }
            i += 1;
            continue;
        }
        if !b.starts_with(b"-") {
            match std::str::from_utf8(b) {
                Ok(s) => revs.push(s),
                Err(_) => can_zero_exit = false,
            }
            i += 1;
            continue;
        }
        match b {
            b"--pickaxe-regex" => pickaxe_regex = true,
            b"--regexp-ignore-case" => icase = true,
            b"-r" => has_recursive = true,
            b"--find-copies-harder" => {
                has_copy_flag = true;
                copy_count = copy_count.saturating_add(2);
                cli_no_renames = false;
            }
            b"-s" | b"--no-patch" => {
                excl_fmt_mask |= 1;
                if excl_fmt_mask.count_ones() > 1 {
                    can_zero_exit = false;
                }
            }
            b"--name-only" => {
                excl_fmt_mask |= 2;
                if excl_fmt_mask.count_ones() > 1 {
                    can_zero_exit = false;
                }
            }
            b"--name-status" => {
                excl_fmt_mask |= 4;
                if excl_fmt_mask.count_ones() > 1 {
                    can_zero_exit = false;
                }
            }
            b"--no-renames" => {
                // Note: in Git `diff.c:diff_setup_done`, `find_copies_harder` (`-C -C`,
                // `--find-copies-harder`, or `-C` atop `diff.renames=copies`) is NOT cleared by a
                // subsequent `--no-renames` and re-enables `DIFF_DETECT_COPY`; retain `copy_count`.
                has_copy_flag = false;
                cli_no_renames = true;
            }
            b"-p"
            | b"-u"
            | b"--patch"
            | b"--raw"
            | b"--stat"
            | b"--numstat"
            | b"--shortstat"
            | b"--summary"
            | b"--full-index"
            | b"--binary"
            | b"--abbrev"
            | b"--no-abbrev"
            | b"--color"
            | b"--no-color"
            | b"--no-ext-diff"
            | b"--no-textconv"
            | b"--root"
            | b"-z"
            | b"-R"
            | b"-w"
            | b"--ignore-all-space"
            | b"-b"
            | b"--ignore-space-change"
            | b"--ignore-space-at-eol"
            | b"--ignore-cr-at-eol"
            | b"--ignore-blank-lines"
            | b"--minimal"
            | b"--patience"
            | b"--histogram" => {}
            _ if b
                .strip_prefix(b"-U")
                .or_else(|| b.strip_prefix(b"--unified="))
                .or_else(|| b.strip_prefix(b"--abbrev="))
                .is_some_and(|d| {
                    !d.is_empty() && d.len() <= 6 && d.iter().all(u8::is_ascii_digit)
                }) => {}
            _ if b
                .strip_prefix(b"--color=")
                .is_some_and(|c| matches!(c, b"always" | b"auto" | b"never")) => {}
            _ if b.strip_prefix(b"--diff-algorithm=").is_some_and(|a| {
                matches!(
                    a,
                    b"patience" | b"minimal" | b"histogram" | b"myers" | b"default"
                )
            }) => {}
            _ if (b == b"-M" || b == b"--find-renames") => {
                cli_no_renames = false;
            }
            _ if b
                .strip_prefix(b"-M")
                .or_else(|| b.strip_prefix(b"--find-renames="))
                .is_some_and(|d| {
                    let d = d.strip_suffix(b"%").unwrap_or(d);
                    !d.is_empty() && d.len() <= 6 && d.iter().all(u8::is_ascii_digit)
                }) =>
            {
                cli_no_renames = false;
            }
            _ if (b == b"-B" || b == b"--break-rewrites")
                || b.strip_prefix(b"-B")
                    .or_else(|| b.strip_prefix(b"--break-rewrites="))
                    .is_some_and(is_valid_break_rewrites) =>
            {
                has_break_rewrites = true;
            }
            _ if (b == b"-C" || b == b"--find-copies") => {
                has_copy_flag = true;
                copy_count = copy_count.saturating_add(1);
                cli_no_renames = false;
            }
            _ if b.strip_prefix(b"-C").is_some_and(|d| {
                let rest = d.strip_prefix(b"C").unwrap_or(d);
                let core = rest.strip_suffix(b"%").unwrap_or(rest);
                (!core.is_empty() || d.starts_with(b"C"))
                    && core.len() <= 6
                    && core.iter().all(u8::is_ascii_digit)
            }) || b.strip_prefix(b"--find-copies=").is_some_and(|d| {
                let core = d.strip_suffix(b"%").unwrap_or(d);
                !core.is_empty() && core.len() <= 6 && core.iter().all(u8::is_ascii_digit)
            }) =>
            {
                has_copy_flag = true;
                let extra = if b.starts_with(b"-CC") { 2 } else { 1 };
                copy_count = copy_count.saturating_add(extra);
                cli_no_renames = false;
            }
            _ => {
                // Unknown or unvalidated option (`--quiet`, `--exit-code`, `-I`, `--find-object`,
                // or invalid flags): delegate validation/execution to stock `git`.
                can_zero_exit = false;
            }
        }
        i += 1;
    }

    if can_zero_exit
        && copy_count < 2
        && (!is_diff_tree || has_recursive)
        && !(g_needle.is_some() && pickaxe_regex)
        && (s_needle.is_some() ^ g_needle.is_some())
        && (1..=2).contains(&revs.len())
        && let Some(repo) = RepoContext::resolve(
            git_bin,
            &sp.global_args,
            &sp.cwd_ov,
            sp.gd_ov.as_ref(),
            &sp.cli_cfg,
        )
        && repo.is_trusted_same_owner_worktree()
        && !repo.cfg.passthrough_only
        && !repo.cfg.index_off
        && !(copy_count >= 1 && repo.cfg.renames_copies)
        && !repo.cfg.has_textconv_driver
        && !repo.has_live_astextplain_attr()
        && !repo.has_ambiguous_head_ref()
    {
        let copies_or_rewrites =
            has_copy_flag || has_break_rewrites || (!cli_no_renames && repo.cfg.renames_copies);
        let (needle_bytes, pk) = match (s_needle, g_needle) {
            (Some(s), None) => (
                s,
                if pickaxe_regex {
                    PickaxeKind::RegexS
                } else {
                    PickaxeKind::LiteralS
                },
            ),
            (None, Some(g)) => (g, PickaxeKind::GrepG),
            _ => unreachable!(),
        };
        // `diffcore-pickaxe.c` always compiles regex pickaxe (`-G`, `-S --pickaxe-regex`) as POSIX ERE,
        // ignoring `grep.patternType=perl`.
        let valid_pat = !needle_bytes.is_empty()
            && !needle_bytes.contains(&0)
            && !(repo.cfg.effective_precompose_unicode()
                && (!needle_bytes.is_ascii()
                    || post_dd.iter().any(|p| !p.as_encoded_bytes().is_ascii())))
            && (!pk.is_regex()
                || ((needle_bytes.is_ascii() || !needle_bytes.contains(&b'['))
                    && is_valid_posix_ere(&needle_bytes, icase)));
        if valid_pat {
            let needle_plan = compile_needle(&needle_bytes, pk, icase, false);
            let eff_icase = icase && pk.is_regex();
            let ps_ok = if post_dd.is_empty() {
                Some(None)
            } else {
                PathSet::compile_raw(&sp.global_args, post_dd, &repo).map(Some)
            };
            let files_collide = dd_pos.is_none()
                && revs
                    .iter()
                    .any(|r| rev_may_name_a_file(&repo.work_base, &OsString::from(*r)));
            if !matches!(needle_plan, NeedlePlan::Unindexed)
                && !files_collide
                && let Some(ps_opt) = ps_ok
            {
                if let Some(mapped) = repo.open_any_valid_index(git_bin) {
                    if (mapped.repo_flags & index::REPO_FLAG_WARN_GITATTR) == 0
                        && !repo.has_warn_worktree_gitattributes()
                        && !(repo.cfg.has_astextplain_textconv
                            && (mapped.repo_flags & index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) != 0)
                    {
                        let pair_cids: Option<(usize, usize)> = if revs.len() == 2 {
                            mapped
                                .resolve_rev_cid(&repo, revs[0])
                                .zip(mapped.resolve_rev_cid(&repo, revs[1]))
                        } else if !is_diff_tree
                            && let Some((lhs, rhs)) = revs[0].split_once("...")
                            && !(lhs.is_empty() && rhs.is_empty())
                            && !lhs.ends_with('.')
                            && !rhs.starts_with('.')
                            && !rhs.contains("..")
                        {
                            let l_s = if lhs.is_empty() { "HEAD" } else { lhs };
                            let r_s = if rhs.is_empty() { "HEAD" } else { rhs };
                            if let (Some(ca), Some(cb)) = (
                                mapped.resolve_rev_cid(&repo, l_s),
                                mapped.resolve_rev_cid(&repo, r_s),
                            ) && let Some(bases) = mapped.merge_bases(ca, cb, false)
                                && bases.len() == 1
                                && let Some(mc) = mapped.lookup_oid(&bases[0])
                            {
                                Some((mc, cb))
                            } else {
                                None
                            }
                        } else if !is_diff_tree
                            && let Some((lhs, rhs)) = revs[0].split_once("..")
                            && !(lhs.is_empty() && rhs.is_empty())
                            && !lhs.ends_with('.')
                            && !rhs.starts_with('.')
                            && !rhs.contains("..")
                        {
                            let l_s = if lhs.is_empty() { "HEAD" } else { lhs };
                            let r_s = if rhs.is_empty() { "HEAD" } else { rhs };
                            mapped
                                .resolve_rev_cid(&repo, l_s)
                                .zip(mapped.resolve_rev_cid(&repo, r_s))
                        } else {
                            None
                        };
                        let eff_rl = sp.cli_cfg.rename_limit.or(repo.cfg.rename_limit);
                        if let Some((c1, c2)) = pair_cids
                            && !matches!(eff_rl, Some(Err(())) | Some(Ok(1..=399)))
                            && mapped.symdiff_may_match_pickaxe(
                                (c1, c2),
                                &needle_plan,
                                ps_opt.as_ref(),
                                eff_icase,
                                copies_or_rewrites,
                                pk == PickaxeKind::GrepG,
                            ) == Some(false)
                            && (cli_no_renames
                                || matches!(eff_rl, Some(Ok(..=0)))
                                || mapped.symdiff_bounded_for_default_renames(
                                    &repo,
                                    c1,
                                    c2,
                                    copies_or_rewrites,
                                ))
                        {
                            tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
                            report_executed_route("accelerated-log");
                            return Some(0);
                        }
                    }
                } else {
                    index::maybe_spawn_background_autowarm(git_bin, &repo);
                }
            }
        }
    }

    if shareable {
        report_executed_route("singleflight-diff");
        return Some(run_empty_tree_diff_singleflight(git_bin, raw_args));
    }
    None
}

pub(super) fn try_accel_blame(
    git_bin: &Path,
    raw_args: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    if sp.saw_dash_c {
        return None;
    }
    let dd_opt = sp.rest.iter().position(|a| a.as_encoded_bytes() == b"--");
    let (opt_end, file_arg, saw_dd) = match dd_opt {
        Some(dd_pos) => {
            let post_dd = &sp.rest[dd_pos + 1..];
            if post_dd.len() != 1 {
                return None;
            }
            (dd_pos, &post_dd[0], true)
        }
        None => {
            if sp.rest.is_empty() {
                return None;
            }
            let last_idx = sp.rest.len() - 1;
            let last_b = sp.rest[last_idx].as_encoded_bytes();
            if last_b.is_empty() || last_b.starts_with(b"-") || last_b.starts_with(b":") {
                return None;
            }
            (last_idx, &sp.rest[last_idx], false)
        }
    };
    let mut rev_rel_idx: Option<usize> = None;
    let mut i = 0usize;
    while i < opt_end {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"-L" {
            if i + 1 >= opt_end {
                return None;
            }
            i += 2;
            continue;
        }
        if !b.starts_with(b"-") {
            if !saw_dd || rev_rel_idx.is_some() || b.windows(2).any(|w| w == b"..") {
                return None;
            }
            rev_rel_idx = Some(i);
            i += 1;
            continue;
        }
        let safe_blame_opt = matches!(
            b,
            b"-b"
                | b"-c"
                | b"-e"
                | b"--show-email"
                | b"-f"
                | b"--show-name"
                | b"-l"
                | b"-n"
                | b"--show-number"
                | b"-p"
                | b"--porcelain"
                | b"--line-porcelain"
                | b"--incremental"
                | b"-s"
                | b"-t"
                | b"-u"
                | b"-w"
                | b"--root"
                | b"--abbrev"
                | b"--no-abbrev"
                | b"--score-debug"
                | b"--color-lines"
                | b"--color-by-age"
                | b"--progress"
                | b"--no-progress"
        ) || (b.starts_with(b"-L") && b.len() > 2)
            || b.starts_with(b"-M")
            || b.starts_with(b"-C")
            || b.strip_prefix(b"--abbrev=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit));
        if !safe_blame_opt {
            return None;
        }
        i += 1;
    }
    let repo = RepoContext::resolve(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        sp.gd_ov.as_ref(),
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    let ps = PathSet::compile_raw(&sp.global_args, std::slice::from_ref(file_arg), &repo)?;
    let exact = ps.exact_repo_paths()?;
    if exact.len() != 1 || exact[0].1 {
        return None;
    }
    let Some(mapped) = repo.open_any_valid_index(git_bin) else {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        return None;
    };
    let start_cid = match rev_rel_idx {
        Some(rel_idx) => {
            let rev_str = std::str::from_utf8(sp.rest[rel_idx].as_encoded_bytes()).ok()?;
            let cid = mapped.resolve_rev_cid(&repo, rev_str)?;
            if !verify_start_commit_regular_file(&repo, &mapped, cid, &exact[0].0) {
                return None;
            }
            cid
        }
        None => {
            let head_oid = repo.head_oid?;
            let cid = mapped.lookup_oid(&head_oid)?;
            let ref_check = if saw_dd {
                None
            } else {
                Some(std::str::from_utf8(file_arg.as_encoded_bytes()).ok()?)
            };
            if !verify_clean_worktree_matches_commit_file(
                &repo,
                &mapped,
                cid,
                &exact[0].0,
                ref_check,
            ) {
                return None;
            }
            cid
        }
    };
    let jumped_cid = mapped.jump_untouched_p0_chain(start_cid, None, &ps)?;
    if jumped_cid == start_cid {
        return None;
    }
    let jumped_hex = OsString::from(hex_oid(&mapped.oid_at(jumped_cid)).as_str());
    let rewritten = match rev_rel_idx {
        Some(rel_idx) => {
            let mut rw = raw_args.to_vec();
            rw[sp.sub_idx + 1 + rel_idx] = jumped_hex;
            rw
        }
        None => {
            let mut rw = Vec::with_capacity(raw_args.len() + 2);
            let insert_at = sp.sub_idx + 1 + opt_end;
            rw.extend_from_slice(&raw_args[..insert_at]);
            rw.push(jumped_hex);
            if !saw_dd {
                rw.push(OsString::from("--"));
            }
            rw.extend_from_slice(&raw_args[insert_at..]);
            rw
        }
    };
    tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
    report_executed_route("accelerated-log");
    Some(run_git_supervised_with_fallback(
        git_bin,
        &rewritten,
        None,
        Some(raw_args),
    ))
}

fn parse_dash_l_file_part(spec: &[u8]) -> Option<&[u8]> {
    if spec.is_empty() {
        return None;
    }
    if spec[0] == b':' {
        // `:<funcname>:<file>`
        let mut esc = false;
        for (i, &c) in spec[1..].iter().enumerate() {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b':' {
                let f = &spec[1 + i + 1..];
                return (!f.is_empty()).then_some(f);
            }
        }
        return None;
    }
    // `<start>[,<end>]:<file>` where `<start>` / `<end>` may be `/regex/` containing `:`!
    let mut pos = 0usize;
    for part in 0..2 {
        if part == 1 {
            if spec.get(pos) == Some(&b',') {
                pos += 1;
            } else {
                break;
            }
        }
        if spec.get(pos) == Some(&b'^') && spec.get(pos + 1) == Some(&b'/') {
            pos += 1;
        }
        if spec.get(pos) == Some(&b'/') {
            pos += 1;
            let mut esc = false;
            let mut closed = false;
            while pos < spec.len() {
                let c = spec[pos];
                pos += 1;
                if esc {
                    esc = false;
                } else if c == b'\\' {
                    esc = true;
                } else if c == b'/' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return None;
            }
        }
        while pos < spec.len() && !matches!(spec[pos], b',' | b':') {
            pos += 1;
        }
    }
    if spec.get(pos) == Some(&b':') {
        let f = &spec[pos + 1..];
        (!f.is_empty()).then_some(f)
    } else {
        None
    }
}

pub(super) fn try_accel_log_line_range(
    git_bin: &Path,
    raw_args: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    if sp.saw_dash_c {
        return None;
    }
    let mut l_spec: Option<OsString> = None;
    let mut rev_rel_idx: Option<usize> = None;
    let mut saw_dashdash = false;
    let mut i = 0usize;
    while i < sp.rest.len() {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"--" {
            if i + 1 < sp.rest.len() {
                return None;
            }
            saw_dashdash = true;
            break;
        }
        if b == b"-L" {
            if l_spec.is_some() {
                return None;
            }
            l_spec = Some(sp.rest.get(i + 1)?.clone());
            i += 2;
            continue;
        }
        if b.starts_with(b"-L") && b.len() > 2 {
            if l_spec.is_some() {
                return None;
            }
            l_spec = Some(cli::slice_os(&sp.rest[i], 2));
            i += 1;
            continue;
        }
        if matches!(b, b"-n" | b"--max-count") {
            let v = sp.rest.get(i + 1)?;
            let vb = v.as_encoded_bytes();
            if vb.is_empty() || !vb.iter().all(u8::is_ascii_digit) {
                return None;
            }
            i += 2;
            continue;
        }
        if !b.starts_with(b"-") {
            if rev_rel_idx.is_some() {
                return None;
            }
            rev_rel_idx = Some(i);
            i += 1;
            continue;
        }
        let safe_l_opt = matches!(
            b,
            b"-s"
                | b"--no-patch"
                | b"-p"
                | b"-u"
                | b"--patch"
                | b"--oneline"
                | b"--pretty"
                | b"--abbrev"
                | b"--no-abbrev"
                | b"--color"
                | b"--no-color"
                | b"--decorate"
                | b"--no-decorate"
        ) || (b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit))
            || b.strip_prefix(b"-n")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || b.strip_prefix(b"--max-count=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || b.strip_prefix(b"-U")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || b.strip_prefix(b"--unified=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || b.strip_prefix(b"--abbrev=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || b.strip_prefix(b"--format=")
                .is_some_and(|fmt| !cli::scan_format_placeholders(fmt).1)
            || b.strip_prefix(b"--pretty=")
                .is_some_and(|fmt| !cli::scan_format_placeholders(fmt).1)
            || b.starts_with(b"--date=")
            || b.starts_with(b"--color=");
        if !safe_l_opt {
            return None;
        }
        i += 1;
    }
    let spec_os = l_spec?;
    let file_bytes = parse_dash_l_file_part(spec_os.as_encoded_bytes())?;
    let file_os = OsString::from(std::str::from_utf8(file_bytes).ok()?);

    let repo = RepoContext::resolve(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        sp.gd_ov.as_ref(),
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.has_unsafe_pretty
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    let ps = PathSet::compile_raw(&sp.global_args, std::slice::from_ref(&file_os), &repo)?;
    let exact = ps.exact_repo_paths()?;
    if exact.len() != 1 || exact[0].1 {
        return None;
    }
    let Some(mapped) = repo.open_any_valid_index(git_bin) else {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        return None;
    };
    let rev_str = match rev_rel_idx {
        None => None,
        Some(ri) => {
            if !saw_dashdash && rev_may_name_a_file(&repo.work_base, &sp.rest[ri]) {
                return None;
            }
            Some(std::str::from_utf8(sp.rest[ri].as_encoded_bytes()).ok()?)
        }
    };
    let (stop_cid, start_cid, base_prefix) = resolve_p0_jump_revs(&mapped, &repo, rev_str)?;
    let (jumped_cid, hit_stop_anc) =
        mapped.jump_untouched_p0_chain_with_stop(start_cid, stop_cid, &ps)?;
    if hit_stop_anc {
        if std::io::stdout().is_terminal() {
            return None;
        }
        // Zero commits in non-empty `A..B` touched `<file>`: validate `-L <spec>` and all CLI
        // option flags against `<B>` in ~1ms so invalid `--date`/`--pretty`/`--color` fail identically.
        let start_hex = hex_oid(&mapped.oid_at(start_cid));
        let mut val_cmd = Command::new(git_bin);
        scrub_internal_zgit_env(&mut val_cmd);
        val_cmd
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(&sp.global_args)
            .arg("log");
        for (idx, a) in sp.rest.iter().enumerate() {
            if Some(idx) == rev_rel_idx || a.as_encoded_bytes() == b"--" {
                continue;
            }
            val_cmd.arg(a);
        }
        let out = val_cmd
            .arg("--max-count=0")
            .arg(start_hex.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()?;
        if out.status.success() && out.stderr.is_empty() {
            tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
            report_executed_route("accelerated-log");
            return Some(0);
        }
        reset_sigpipe_default();
        let _ = std::io::stderr().write_all(&out.stderr);
        let _ = std::io::stdout().write_all(&out.stdout);
        return Some(out.status.code().unwrap_or(128));
    }
    if jumped_cid == start_cid
        || !verify_start_commit_regular_file(&repo, &mapped, start_cid, &exact[0].0)
    {
        return None;
    }
    let j_hex = hex_oid(&mapped.oid_at(jumped_cid));
    let new_rev_arg = match base_prefix {
        Some(l_hex) => OsString::from(format!("{l_hex}..{j_hex}")),
        None => OsString::from(j_hex.as_str()),
    };
    let mut rewritten = raw_args.to_vec();
    match rev_rel_idx {
        Some(ri) => rewritten[sp.sub_idx + 1 + ri] = new_rev_arg,
        None => {
            if let Some(dd_abs) = rewritten[sp.sub_idx + 1..]
                .iter()
                .position(|a| a.as_encoded_bytes() == b"--")
                .map(|p| sp.sub_idx + 1 + p)
            {
                rewritten.insert(dd_abs, new_rev_arg);
            } else {
                rewritten.push(new_rev_arg);
            }
        }
    }
    tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
    report_executed_route("accelerated-log");
    Some(run_git_supervised_with_fallback(
        git_bin,
        &rewritten,
        None,
        Some(raw_args),
    ))
}

pub(super) fn try_accel_git_grep(
    git_bin: &Path,
    raw_args: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    if sp.saw_dash_c || env::var_os("GIT_ATTR_SOURCE").is_some() {
        return None;
    }
    let dd_pos = sp.rest.iter().position(|a| a.as_encoded_bytes() == b"--");
    let opt_part = match dd_pos {
        Some(p) => &sp.rest[..p],
        None => sp.rest,
    };
    let post_dd = match dd_pos {
        Some(p) => &sp.rest[p + 1..],
        None => &[][..],
    };

    let mut cli_mode: Option<u8> = None;
    let mut icase = false;
    let mut all_match = false;
    let mut explicit_no_submod = false;
    let mut explicit_pats: Vec<Vec<u8>> = Vec::new();
    let mut flag_and_pat_args: Vec<OsString> = Vec::new();
    let mut pos_rel_indices: Vec<usize> = Vec::new();

    let mut i = 0usize;
    while i < opt_part.len() {
        let b = opt_part[i].as_encoded_bytes();
        if !b.starts_with(b"-") {
            pos_rel_indices.push(i);
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-v"
                | b"--invert-match"
                | b"-L"
                | b"--files-without-match"
                | b"--name-status"
                | b"--cached"
                | b"--index"
                | b"--untracked"
                | b"--no-index"
                | b"--exclude-standard"
                | b"--recurse-submodules"
                | b"--and"
                | b"--or"
                | b"--not"
                | b"-f"
                | b"-O"
                | b"--open-files-in-pager"
        ) || b.starts_with(b"-f")
            || b.starts_with(b"-O")
            || b.starts_with(b"--open-files-in-pager=")
        {
            return None;
        }
        if b == b"-e" {
            let p = opt_part.get(i + 1)?;
            explicit_pats.push(p.as_encoded_bytes().to_vec());
            flag_and_pat_args.push(opt_part[i].clone());
            flag_and_pat_args.push(p.clone());
            i += 2;
            continue;
        }
        if let Some(inline_p) = b.strip_prefix(b"-e").filter(|x| !x.is_empty()) {
            explicit_pats.push(inline_p.to_vec());
            flag_and_pat_args.push(opt_part[i].clone());
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-C" | b"-A" | b"-B" | b"-m" | b"--max-count" | b"--threads"
        ) {
            let v = opt_part.get(i + 1)?.clone();
            flag_and_pat_args.push(opt_part[i].clone());
            flag_and_pat_args.push(v);
            i += 2;
            continue;
        }
        match b {
            b"-i" | b"--ignore-case" => icase = true,
            b"-F" | b"--fixed-strings" => cli_mode = Some(3),
            b"-E" | b"--extended-regexp" => cli_mode = Some(2),
            b"-G" | b"--basic-regexp" => cli_mode = Some(1),
            b"-P" | b"--perl-regexp" => cli_mode = Some(4),
            b"--all-match" => all_match = true,
            b"--no-recurse-submodules" => explicit_no_submod = true,
            b"-w"
            | b"--word-regexp"
            | b"-n"
            | b"--line-number"
            | b"-l"
            | b"--files-with-matches"
            | b"--name-only"
            | b"-c"
            | b"--count"
            | b"-h"
            | b"-H"
            | b"-I"
            | b"-q"
            | b"--quiet"
            | b"--heading"
            | b"--break"
            | b"--full-name"
            | b"-z"
            | b"--null"
            | b"--column"
            | b"--color"
            | b"--no-color" => {}
            _ if b.starts_with(b"--color=")
                || b.starts_with(b"--max-count=")
                || b.starts_with(b"--threads=")
                || (b.len() > 2
                    && matches!(b[1], b'C' | b'A' | b'B' | b'm')
                    && b[2..].iter().all(u8::is_ascii_digit)) => {}
            _ => return None,
        }
        flag_and_pat_args.push(opt_part[i].clone());
        i += 1;
    }

    let rev_rel_indices: &[usize] = if explicit_pats.is_empty() {
        let first_pos = *pos_rel_indices.first()?;
        explicit_pats.push(opt_part[first_pos].as_encoded_bytes().to_vec());
        flag_and_pat_args.push(opt_part[first_pos].clone());
        &pos_rel_indices[1..]
    } else {
        &pos_rel_indices[..]
    };
    if rev_rel_indices.len() < 2 {
        // Single-revision `git grep <pat> <rev>` only inspects one tree (natively multithreaded
        // in C); pruning across multiple revision arguments (`len >= 2`) saves `N - 1` full tree walks.
        return None;
    }

    let repo = RepoContext::resolve(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        sp.gd_ov.as_ref(),
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.passthrough_only
        || repo.cfg.index_off
        || (repo.cfg.submodule_recurse && !explicit_no_submod)
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    if dd_pos.is_none() {
        for &ri in rev_rel_indices {
            if rev_may_name_a_file(&repo.work_base, &opt_part[ri]) {
                return None;
            }
        }
    }
    let Some(mapped) = repo.open_any_valid_index(git_bin) else {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
        return None;
    };

    let eff_mode = cli_mode
        .or_else(|| repo.cfg.grep_pattern_type.filter(|&m| m != 0))
        .unwrap_or(if repo.cfg.grep_extended { 2 } else { 0 });
    let base_icase = icase || repo.cfg.grep_icase;
    if repo.cfg.effective_precompose_unicode()
        && (explicit_pats.iter().any(|p| !p.is_ascii())
            || post_dd.iter().any(|p| !p.as_encoded_bytes().is_ascii()))
    {
        return None;
    }

    let mut rev_cids = Vec::with_capacity(rev_rel_indices.len());
    for &ri in rev_rel_indices {
        let rs = std::str::from_utf8(opt_part[ri].as_encoded_bytes()).ok()?;
        rev_cids.push(mapped.resolve_rev_cid(&repo, rs)?);
    }
    let ps = if post_dd.is_empty() {
        None
    } else {
        Some(PathSet::compile_raw(&sp.global_args, post_dd, &repo)?)
    };

    let keep = if all_match {
        // Under `git grep --all-match`, patterns may match across DIFFERENT lines of the SAME file,
        // NOT across distinct files in the tree; evaluate each indexed pattern independently and
        // intersect surviving revisions (`keep[j] &= pk[j]`), skipping unindexed patterns.
        let mut indexed_plans = Vec::with_capacity(explicit_pats.len());
        for p in &explicit_pats {
            let (pl, inline_ic) = compile_snapshot_grep_pattern(p, eff_mode, base_icase);
            if matches!(pl, NeedlePlan::Indexed(_)) {
                indexed_plans.push((pl, base_icase || inline_ic));
            }
        }
        if indexed_plans.is_empty() {
            return None;
        }
        let mut acc = vec![true; rev_cids.len()];
        for (pl, pat_ic) in &indexed_plans {
            let pk = mapped.filter_revs_matching_snapshot(&rev_cids, pl, ps.as_ref(), *pat_ic)?;
            for (a, &b) in acc.iter_mut().zip(pk.iter()) {
                *a &= b;
            }
            if !acc.iter().any(|&k| k) {
                break;
            }
        }
        acc
    } else {
        let mut eff_icase = base_icase;
        let mut needle_iter = explicit_pats.iter().map(|p| {
            let (pl, inline_ic) = compile_snapshot_grep_pattern(p, eff_mode, base_icase);
            eff_icase |= inline_ic;
            pl
        });
        let mut needle = needle_iter.next()?;
        for nxt in needle_iter {
            needle = disjunct_needle_plans(needle, nxt);
        }
        if matches!(needle, NeedlePlan::Unindexed) {
            return None;
        }
        mapped.filter_revs_matching_snapshot(&rev_cids, &needle, ps.as_ref(), eff_icase)?
    };
    let kept_count = keep.iter().filter(|&&k| k).count();
    if kept_count == rev_rel_indices.len() {
        return None;
    }

    if kept_count == 0 {
        let first_rev = &opt_part[rev_rel_indices[0]];
        let mut val_cmd = Command::new(git_bin);
        scrub_internal_zgit_env(&mut val_cmd);
        let out = val_cmd
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(&sp.global_args)
            .arg("grep")
            .args(&flag_and_pat_args)
            .arg(first_rev)
            .arg("--")
            .arg(":(exclude)*")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()?;
        if out.status.code() == Some(1) && out.stderr.is_empty() && out.stdout.is_empty() {
            tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
            report_executed_route("accelerated-log");
            return Some(1);
        }
        reset_sigpipe_default();
        let _ = std::io::stderr().write_all(&out.stderr);
        let _ = std::io::stdout().write_all(&out.stdout);
        return Some(out.status.code().unwrap_or(128));
    }

    let mut drop_rel = vec![false; sp.rest.len()];
    for (&ri, &k) in rev_rel_indices.iter().zip(keep.iter()) {
        if !k {
            drop_rel[ri] = true;
        }
    }
    let mut rewritten = Vec::with_capacity(raw_args.len());
    rewritten.extend_from_slice(&raw_args[..=sp.sub_idx]);
    for (idx, a) in sp.rest.iter().enumerate() {
        if !drop_rel[idx] {
            rewritten.push(a.clone());
        }
    }
    tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
    report_executed_route("accelerated-log");
    if cli::is_shareable_grep(sp.rest) {
        Some(run_empty_tree_diff_singleflight(git_bin, &rewritten))
    } else {
        Some(run_git_supervised_with_fallback(
            git_bin,
            &rewritten,
            None,
            Some(raw_args),
        ))
    }
}
