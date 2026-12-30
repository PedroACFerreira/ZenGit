//! `ZGITIDX1` DAG & Bloom pruning accelerators for `merge-base`, `tag`/`branch`/`for-each-ref`
//! reachability filters, `last-modified`, and `diff`/`diff-tree` pickaxe.

use std::{collections::HashSet, ffi::OsString, io::IsTerminal, path::Path};

use crate::{
    cli,
    guard::{run_empty_tree_diff_singleflight, run_git_supervised_with_fallback},
    index::{self, PathSet},
    needle::{NeedlePlan, PickaxeKind, compile_needle},
    odb::{self, Oid20, hex_oid, serialize_oids_hex_lines},
    regex_valid::is_valid_posix_ere,
    stats,
    tools::report_executed_route,
};

use super::{
    ReadonlySplit, default_paginate_on_tty, emit_accel_raw_or_fallback, explicit_paginate_on_tty,
    finish_accel_code, flag_in, is_ascii_digits_bounded, open_index_or_autowarm,
    resolve_fp_jump_revs, rev_may_name_a_file, split_at_dashdash, split_valid_dot_range,
};

pub(super) fn try_accel_merge_base(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c || explicit_paginate_on_tty(&sp.global_args) {
        return None;
    }
    let (mut is_anc, mut want_all, mut revs) = (false, false, Vec::with_capacity(2));
    for a in sp.rest {
        match a.as_encoded_bytes() {
            b"--is-ancestor" => is_anc = true,
            b"-a" | b"--all" => want_all = true,
            b if b.starts_with(b"-") => return None,
            b => revs.push(std::str::from_utf8(b).ok()?),
        }
    }
    if revs.len() != 2 || (is_anc && want_all) {
        return None;
    }
    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.index_off
        || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    let from_graph = || merge_base_from_commit_graph(&repo, revs[0], revs[1], is_anc, want_all);
    // A commit-graph answers without mapping a `.zgidx` that can run to hundreds of megabytes.
    let graph_first = odb::CommitGraphPainter::graph_file_exists(&repo.common_git_dir);
    if graph_first && let Some(code) = from_graph() {
        return Some(code);
    }
    let from_objects = || if graph_first { None } else { from_graph() };
    let Some(mapped) = open_index_or_autowarm(git_bin, &repo) else {
        return from_objects();
    };
    let out = (|| -> Option<i32> {
        let (c1, c2) =
            (mapped.resolve_rev_cid(&repo, revs[0])?, mapped.resolve_rev_cid(&repo, revs[1])?);
        if is_anc {
            let anc = mapped.is_ancestor(c1, c2)?;
            return (!mapped.has_corrupt_block())
                .then(|| finish_accel_code(stats::ROUTE_ACCEL_LOG, i32::from(!anc)))?;
        }
        let bases = mapped.merge_bases(c1, c2, want_all)?;
        if mapped.has_corrupt_block() || (!want_all && bases.len() > 1) {
            return None;
        }
        if bases.is_empty() {
            return finish_accel_code(stats::ROUTE_ZERO_HIT_FAST, 1);
        }
        emit_accel_raw_or_fallback(&serialize_oids_hex_lines(&bases))
    })();
    if out.is_none() && mapped.has_corrupt_block() {
        index::maybe_spawn_background_autowarm(git_bin, &repo);
    }
    // The index can lag behind commits made since it was built.
    out.or_else(from_objects)
}

/// Answers `merge-base` without a `.zgidx` from `commit-graph` rows plus recent commit headers.
/// Several merge bases without `--all` are left to Git, which picks one by corrected commit date.
fn merge_base_from_commit_graph(
    repo: &index::RepoContext,
    a: &str,
    b: &str,
    is_anc: bool,
    want_all: bool,
) -> Option<i32> {
    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let mut painter = odb::CommitGraphPainter::new(&odb)?;
    let commit = |rev: &str| odb.peel_to_commit_oid(&repo.resolve_rev_to_oid(&odb, rev)?);
    let (a, b) = (commit(a)?, commit(b)?);
    if is_anc {
        let anc = painter.is_ancestor(&a, &b)?;
        return finish_accel_code(stats::ROUTE_ACCEL_LOG, i32::from(!anc));
    }
    let bases = painter.merge_bases(&a, &b)?;
    if bases.is_empty() {
        return finish_accel_code(stats::ROUTE_ZERO_HIT_FAST, 1);
    }
    if !want_all && bases.len() > 1 {
        return None;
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
    bin: &Path,
    raw: &[OsString],
    kind: RefSubcmd,
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    const TAG_FLAGS: &str = "-l --list --color --no-color --column --no-column";
    const BRANCH_FLAGS: &str = "-l --list -r --remotes -a --all -v -vv --verbose --abbrev \
        --no-abbrev --color --no-color --column --no-column";
    const FER_QUOTES: &str = "-s --shell -p --perl --python --tcl";
    const BASIC_LIST: &str = "-l --list -r --remotes -a --all --no-color";

    if sp.saw_dash_c {
        return None;
    }
    let (is_tag, is_branch, is_fer) =
        (kind == RefSubcmd::Tag, kind == RefSubcmd::Branch, kind == RefSubcmd::ForEachRef);
    let parse_nonneg_i32 = |b: &[u8]| {
        std::str::from_utf8(b).ok().and_then(|s| s.parse::<i32>().ok()).is_some_and(|n| n >= 0)
    };

    let (mut filter_op, mut other_flags, mut patterns) =
        (None::<(RefFilterOp, &str)>, Vec::new(), Vec::new());
    let (mut branch_scope, mut has_sort_or_fmt, mut quote_cnt) = (0u8, false, 0u8);
    let (mut branch_col_opt, mut branch_saw_verbose, mut after_dd, mut i) =
        (None, false, false, 0usize);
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
            filter_op.is_none().then_some(())?;
            match sp.rest.get(i + 1).map(|a| a.as_encoded_bytes()) {
                None | Some(b"--") => {
                    filter_op = Some((op, "HEAD"));
                    i += 1;
                }
                Some(nb) if !nb.starts_with(b"-") && !nb.is_empty() => {
                    filter_op = Some((op, std::str::from_utf8(nb).ok()?));
                    i += 2;
                }
                _ => return None,
            }
            continue;
        }
        if let Some((op, val)) = b
            .strip_prefix(b"--contains=")
            .map(|v| (RefFilterOp::Contains, v))
            .or_else(|| b.strip_prefix(b"--no-contains=").map(|v| (RefFilterOp::NoContains, v)))
            .or_else(|| b.strip_prefix(b"--merged=").map(|v| (RefFilterOp::Merged, v)))
            .or_else(|| b.strip_prefix(b"--no-merged=").map(|v| (RefFilterOp::NoMerged, v)))
        {
            (filter_op.is_none() && !val.is_empty()).then_some(())?;
            filter_op = Some((op, std::str::from_utf8(val).ok()?));
            i += 1;
            continue;
        }
        if !b.starts_with(b"-") {
            patterns.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        if matches!(b, b"--sort" | b"--format") || (is_fer && b == b"--count") {
            let v = sp.rest.get(i + 1)?;
            if b == b"--count" && !parse_nonneg_i32(v.as_encoded_bytes()) {
                return None;
            }
            has_sort_or_fmt |= b != b"--count";
            other_flags.extend([sp.rest[i].clone(), v.clone()]);
            i += 2;
            continue;
        }
        if b.starts_with(b"--sort=") || b.starts_with(b"--format=") {
            has_sort_or_fmt = true;
            other_flags.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        if (is_fer && b.strip_prefix(b"--count=").is_some_and(parse_nonneg_i32))
            || b.strip_prefix(b"--color=")
                .is_some_and(|c| matches!(c, b"always" | b"auto" | b"never"))
        {
            other_flags.push(sp.rest[i].clone());
            i += 1;
            continue;
        }
        let valid_flag = if is_tag {
            flag_in(b, TAG_FLAGS)
        } else if is_branch {
            if matches!(b, b"-r" | b"--remotes") {
                branch_scope = 1;
            } else if matches!(b, b"-a" | b"--all") {
                branch_scope = 2;
            }
            if b == b"--column" {
                branch_col_opt = Some(true);
            } else if b == b"--no-column" {
                branch_col_opt = Some(false);
            } else if matches!(b, b"-v" | b"-vv" | b"--verbose") {
                branch_saw_verbose = true;
            }
            flag_in(b, BRANCH_FLAGS)
                || b.strip_prefix(b"--abbrev=").is_some_and(|d| is_ascii_digits_bounded(d, 6))
        } else {
            if flag_in(b, FER_QUOTES) {
                quote_cnt += 1;
                (quote_cnt <= 1).then_some(())?;
            }
            flag_in(b, FER_QUOTES) || matches!(b, b"--color" | b"--no-color")
        };
        if !valid_flag || (branch_col_opt == Some(true) && branch_saw_verbose) {
            return None;
        }
        other_flags.push(sp.rest[i].clone());
        i += 1;
    }
    let (op, target_str) = filter_op?;
    let repo = sp.resolve_trusted_repo(bin)?;
    if repo.cfg.index_off
        || repo.cfg.is_reftable
        || repo.has_ambiguous_head_ref()
        || (is_branch
            && branch_saw_verbose
            && branch_col_opt.unwrap_or_else(|| repo.cfg.effective_branch_column()))
        || (is_fer
            && repo.git_dir != repo.common_git_dir
            && ["refs/bisect", "refs/rewritten", "refs/worktree"]
                .iter()
                .any(|s| repo.git_dir.join(s).exists()))
    {
        return None;
    }
    if is_branch && branch_scope != 1 {
        let on_local = repo
            .read_head_symref_target()
            .ok()
            .flatten()
            .is_some_and(|t| t.starts_with("refs/heads/"));
        if !on_local
            || ["rebase-merge", "rebase-apply", "BISECT_START"]
                .iter()
                .any(|s| repo.git_dir.join(s).exists())
        {
            return None;
        }
    }
    let mapped = open_index_or_autowarm(bin, &repo)?;
    let Some((all_refs, raw_hits)) = (|| {
        let target_cid = mapped.resolve_rev_cid(&repo, target_str)?;

        let mut all_refs: Vec<(String, Oid20)> = Vec::new();
        if is_tag {
            all_refs.extend(repo.list_refs_strict("refs/tags/")?);
        } else if is_branch {
            if branch_scope != 1 {
                all_refs.extend(repo.list_refs_strict("refs/heads/")?);
            }
            if branch_scope != 0 {
                all_refs.extend(repo.list_refs_strict("refs/remotes/")?);
            }
        } else if patterns.is_empty() {
            all_refs.extend(repo.list_refs_strict("refs/")?);
        } else {
            let mut norm_pats: Vec<(&str, String)> = Vec::with_capacity(patterns.len());
            for p in &patterns {
                let ps = p
                    .to_str()
                    .filter(|s| s.starts_with("refs/") && !s.contains(['*', '?', '[', '\\']))?;
                norm_pats
                    .push((ps, if ps.ends_with('/') { ps.to_string() } else { format!("{ps}/") }));
            }
            if norm_pats.len() == 1 && norm_pats[0].0.ends_with('/') {
                all_refs.extend(repo.list_refs_strict(norm_pats[0].0)?);
            } else {
                let scan_pfx = if norm_pats.len() == 1 {
                    norm_pats[0]
                        .0
                        .rsplit_once('/')
                        .map_or_else(|| "refs/".to_string(), |(p, _)| format!("{p}/"))
                } else {
                    "refs/".to_string()
                };
                all_refs.extend(repo.list_refs_strict(&scan_pfx)?.into_iter().filter(|(r, _)| {
                    norm_pats.iter().any(|(ex, pf)| r == ex || r.starts_with(pf.as_str()))
                }));
            }
        }

        let (mut tip_cids, mut odb_opt) = (Vec::with_capacity(all_refs.len()), None);
        for (full_name, oid) in &all_refs {
            if let Some(cid) = mapped.lookup_oid(oid) {
                tip_cids.push(cid);
            } else if full_name.starts_with("refs/tags/") {
                let odb = match &odb_opt {
                    Some(o) => o,
                    None => odb_opt.insert(odb::GitOdb::open_fast(&repo.common_git_dir)?),
                };
                tip_cids.push(mapped.lookup_oid(&odb.peel_any_tag(oid)?)?);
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
        (!mapped.has_corrupt_block()).then_some((all_refs, raw_hits))
    })() else {
        if mapped.has_corrupt_block() {
            index::maybe_spawn_background_autowarm(bin, &repo);
        }
        return None;
    };
    let invert = matches!(op, RefFilterOp::NoContains | RefFilterOp::NoMerged);
    let matched: Vec<&str> = all_refs
        .iter()
        .zip(raw_hits.iter())
        .filter(|&(_, &hit)| hit ^ invert)
        .map(|((full, _), _)| {
            if is_fer {
                full.as_str()
            } else if is_tag {
                full.strip_prefix("refs/tags/").unwrap_or(full)
            } else {
                full.strip_prefix("refs/heads/")
                    .or_else(|| full.strip_prefix("refs/remotes/"))
                    .unwrap_or(full)
            }
        })
        .collect();

    if matched.is_empty() {
        return (!has_sort_or_fmt
            && other_flags.iter().all(|f| flag_in(f.as_encoded_bytes(), BASIC_LIST))
            && !(is_tag && repo.cfg.has_tag_sort)
            && !(is_branch && repo.cfg.has_branch_sort))
            .then(|| finish_accel_code(stats::ROUTE_ZERO_HIT_FAST, 0))?;
    }

    if !std::io::stdout().is_terminal()
        && ((is_tag
            && patterns.is_empty()
            && !repo.cfg.has_tag_sort
            && !repo.cfg.effective_tag_column()
            && other_flags.iter().all(|f| matches!(f.as_encoded_bytes(), b"-l" | b"--list")))
            || (is_fer
                && other_flags.len() == 1
                && other_flags[0].as_encoded_bytes() == b"--format=%(refname)"))
    {
        let mut buf = Vec::with_capacity(matched.len() * 32);
        for m in &matched {
            buf.extend_from_slice(m.as_bytes());
            buf.push(b'\n');
        }
        return emit_accel_raw_or_fallback(&buf);
    }

    let branch_no_ambig = !(is_branch && branch_scope == 2) || {
        let head_short: HashSet<&str> =
            all_refs.iter().filter_map(|(f, _)| f.strip_prefix("refs/heads/")).collect();
        !all_refs
            .iter()
            .filter_map(|(f, _)| f.strip_prefix("refs/remotes/"))
            .any(|rem| head_short.contains(rem))
    };
    if (1..=256).contains(&matched.len())
        && matched.iter().all(|s| !s.contains(['*', '?', '[', '\\']))
        && (is_fer || (patterns.is_empty() && (is_tag || (is_branch && branch_no_ambig))))
    {
        let mut rw =
            Vec::with_capacity(sp.global_args.len() + other_flags.len() + matched.len() + 4);
        rw.extend(sp.global_args.iter().cloned());
        rw.push(OsString::from(match kind {
            RefSubcmd::Tag => "tag",
            RefSubcmd::Branch => "branch",
            RefSubcmd::ForEachRef => "for-each-ref",
        }));
        rw.extend(other_flags);
        if !is_fer {
            rw.push(OsString::from("-l"));
        }
        rw.push(OsString::from("--"));
        rw.extend(matched.into_iter().map(OsString::from));
        let _ = finish_accel_code(stats::ROUTE_ACCEL_LOG, 0);
        return Some(run_git_supervised_with_fallback(bin, &rw, None, Some(raw)));
    }
    None
}

pub(super) fn try_accel_last_modified(
    bin: &Path,
    raw: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    if sp.saw_dash_c || cli::has_unshareable_special_arg(sp.rest) {
        return None;
    }
    let (opt_part, post_dd, dd_pos) = split_at_dashdash(sp.rest);
    let (mut rev_rel_idx, mut has_show_trees, mut i) = (None, false, 0usize);
    while i < opt_part.len() {
        let b = opt_part[i].as_encoded_bytes();
        if b == b"--max-depth" {
            std::str::from_utf8(opt_part.get(i + 1)?.as_encoded_bytes())
                .ok()?
                .parse::<i32>()
                .ok()?;
            i += 2;
        } else if let Some(dv) = b.strip_prefix(b"--max-depth=") {
            std::str::from_utf8(dv).ok()?.parse::<i32>().ok()?;
            i += 1;
        } else if matches!(b, b"-t" | b"--show-trees") {
            has_show_trees = true;
            i += 1;
        } else if b == b"--no-show-trees" {
            has_show_trees = false;
            i += 1;
        } else if flag_in(b, "-r --recursive --no-recursive -z") {
            i += 1;
        } else if b.starts_with(b"-") || rev_rel_idx.is_some() {
            return None;
        } else {
            rev_rel_idx = Some(i);
            i += 1;
        }
    }

    if !has_show_trees
        && !post_dd.is_empty()
        && let Some(repo) = sp.resolve_trusted_repo(bin)
        && !repo.cfg.passthrough_only
        && !repo.cfg.index_off
        && !repo.has_ambiguous_head_ref()
        && let Some(ps) = PathSet::compile_raw(&sp.global_args, post_dd, &repo)
        && let Some(mapped) = open_index_or_autowarm(bin, &repo)
    {
        let rev_s = rev_rel_idx.map(|ri| std::str::from_utf8(opt_part[ri].as_encoded_bytes()).ok());
        if !matches!(rev_s, Some(None))
            && let Some((stop_cid, start_cid, base_prefix)) =
                resolve_fp_jump_revs(&mapped, &repo, rev_s.flatten())
        {
            let jumped = match stop_cid {
                Some(sc) => mapped.jump_untouched_p0_chain_before_stop(start_cid, Some(sc), &ps),
                None => mapped.jump_untouched_p0_chain(start_cid, None, &ps),
            };
            if let Some(jc) = jumped.filter(|&jc| jc != start_cid)
                && let Some(j_oid) = mapped.checked_oid_at(jc)
                && !mapped.has_corrupt_block()
            {
                let j_hex = hex_oid(&j_oid);
                let new_rev = base_prefix.map_or_else(
                    || OsString::from(j_hex.as_str()),
                    |l| OsString::from(format!("{l}..{j_hex}")),
                );
                let mut rw = raw.to_vec();
                match rev_rel_idx {
                    Some(ri) => rw[sp.sub_idx + 1 + ri] = new_rev,
                    None => rw.insert(sp.sub_idx + 1 + dd_pos.unwrap(), new_rev),
                }
                let _ = finish_accel_code(stats::ROUTE_ACCEL_LOG, 0);
                return Some(run_empty_tree_diff_singleflight(bin, &rw));
            }
        }
        if mapped.has_corrupt_block() {
            index::maybe_spawn_background_autowarm(bin, &repo);
        }
    }

    report_executed_route("singleflight-diff");
    Some(run_empty_tree_diff_singleflight(bin, raw))
}

fn try_pickaxe_zero_exit(
    bin: &Path,
    sp: &ReadonlySplit<'_>,
    (is_dt, post_dd, dd_pos, revs): (bool, &[OsString], Option<usize>, &[&str]),
    (s_needle, g_needle, px_re, icase): (Option<Vec<u8>>, Option<Vec<u8>>, bool, bool),
    (has_copy, copy_cnt, no_ren, has_br): (bool, u8, bool, bool),
) -> Option<i32> {
    if copy_cnt >= 2
        || (g_needle.is_some() && px_re)
        || !(s_needle.is_some() ^ g_needle.is_some())
        || !(1..=2).contains(&revs.len())
    {
        return None;
    }
    let repo = sp.resolve_trusted_repo(bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || (copy_cnt >= 1 && repo.cfg.renames_copies)
        || repo.cfg.has_textconv_driver
        || repo.has_live_astextplain_attr()
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    let copies_or_rewrites = has_copy || has_br || (!no_ren && repo.cfg.renames_copies);
    let (nb, pk) = match (s_needle, g_needle) {
        (Some(s), None) => (s, if px_re { PickaxeKind::RegexS } else { PickaxeKind::LiteralS }),
        (None, Some(g)) => (g, PickaxeKind::GrepG),
        _ => return None,
    };
    if nb.is_empty()
        || nb.contains(&0)
        || (repo.cfg.effective_precompose_unicode()
            && (!nb.is_ascii() || post_dd.iter().any(|p| !p.as_encoded_bytes().is_ascii())))
        || (pk.is_regex()
            && ((!nb.is_ascii() && nb.contains(&b'[')) || !is_valid_posix_ere(&nb, icase)))
        || (dd_pos.is_none()
            && revs.iter().any(|r| rev_may_name_a_file(&repo.work_base, &OsString::from(*r))))
    {
        return None;
    }
    let needle_plan = compile_needle(&nb, pk, icase, false);
    (!matches!(needle_plan, NeedlePlan::Unindexed)).then_some(())?;
    let ps_opt = if post_dd.is_empty() {
        None
    } else {
        Some(PathSet::compile_raw(&sp.global_args, post_dd, &repo)?)
    };
    let m = open_index_or_autowarm(bin, &repo)?;
    let out = (|| -> Option<i32> {
        if (m.repo_flags & index::REPO_FLAG_WARN_GITATTR) != 0
            || repo.has_warn_worktree_gitattributes()
            || (repo.cfg.has_astextplain_textconv
                && (m.repo_flags & index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) != 0)
        {
            return None;
        }
        let (c1, c2) = if revs.len() == 2 {
            (m.resolve_rev_cid(&repo, revs[0])?, m.resolve_rev_cid(&repo, revs[1])?)
        } else {
            let (ls, rs, is_sym) = (!is_dt).then(|| split_valid_dot_range(revs[0]))??;
            let (ca, cb) = (m.resolve_rev_cid(&repo, ls)?, m.resolve_rev_cid(&repo, rs)?);
            if is_sym {
                let bases = m.merge_bases(ca, cb, false)?;
                (bases.len() == 1).then(|| m.lookup_oid(&bases[0]).map(|mc| (mc, cb)))??
            } else {
                (ca, cb)
            }
        };
        let eff_rl = sp.cli_cfg.rename_limit.or(repo.cfg.rename_limit);
        (!matches!(eff_rl, Some(Err(())) | Some(Ok(1..=399)))
            && m.symdiff_may_match_pickaxe(
                (c1, c2),
                &needle_plan,
                ps_opt.as_ref(),
                icase && pk.is_regex(),
                copies_or_rewrites,
                pk == PickaxeKind::GrepG,
            ) == Some(false)
            && (no_ren
                || matches!(eff_rl, Some(Ok(..=0)))
                || m.symdiff_bounded_for_default_renames(&repo, c1, c2, copies_or_rewrites))
            && !m.has_corrupt_block())
        .then(|| finish_accel_code(stats::ROUTE_ZERO_HIT_FAST, 0))?
    })();
    if out.is_none() && m.has_corrupt_block() {
        index::maybe_spawn_background_autowarm(bin, &repo);
    }
    out
}

pub(super) fn try_accel_diff_pickaxe(
    bin: &Path,
    raw: &[OsString],
    sp: &ReadonlySplit<'_>,
    is_dt: bool,
) -> Option<i32> {
    const SAFE_DIFF: &str = "-p -u --patch --raw --stat --numstat --shortstat --summary --full-index \
        --binary --abbrev --no-abbrev --color --no-color --no-ext-diff --no-textconv --root -z -R \
        -w --ignore-all-space -b --ignore-space-change --ignore-space-at-eol --ignore-cr-at-eol \
        --ignore-blank-lines --minimal --patience --histogram";
    let (opt_part, post_dd, dd_pos) = split_at_dashdash(sp.rest);

    let (mut s_needle, mut g_needle, mut pickaxe_regex, mut icase) = (None, None, false, false);
    let has_special_path = cli::has_unshareable_special_arg(sp.rest);
    let (mut can_zero_exit, mut shareable) = (
        !sp.saw_dash_c && !std::io::stdout().is_terminal() && !has_special_path,
        !has_special_path,
    );
    let (mut has_copy_flag, mut copy_count, mut cli_no_renames, mut has_break_rewrites) =
        (false, 0u8, false, false);
    let (mut has_recursive, mut revs) = (!is_dt, Vec::new());

    let is_valid_df = |df: &[u8]| {
        !df.is_empty() && df.iter().all(|&c| b"ACDMRTUXB*".contains(&c.to_ascii_uppercase()))
    };
    let is_pct_digits = |d: &[u8]| is_ascii_digits_bounded(d.strip_suffix(b"%").unwrap_or(d), 6);
    let is_valid_br = |d: &[u8]| {
        let side = |s: &[u8]| {
            s.strip_suffix(b"%").unwrap_or(s).len() <= 6
                && s.strip_suffix(b"%").unwrap_or(s).iter().all(u8::is_ascii_digit)
        };
        let mut p = d.split(|&c| c == b'/');
        !d.is_empty()
            && p.next().is_some_and(side)
            && p.next().is_none_or(side)
            && p.next().is_none()
    };

    let (mut excl_fmt_mask, mut i) = (0u8, 0usize);
    while i < opt_part.len() {
        let b = opt_part[i].as_encoded_bytes();
        if matches!(b, b"--stdin" | b"--no-index" | b"--ext-diff")
            || b.starts_with(b"--output")
            || b.starts_with(b"-O")
        {
            shareable = false;
            can_zero_exit = false;
            break;
        }
        if b == b"-S"
            || b == b"-G"
            || ((b.starts_with(b"-S") || b.starts_with(b"-G")) && b.len() > 2)
        {
            let (val, step) = if b.len() == 2 {
                (opt_part.get(i + 1)?.as_encoded_bytes().to_vec(), 2)
            } else {
                (b[2..].to_vec(), 1)
            };
            if s_needle.is_some() || g_needle.is_some() {
                can_zero_exit = false;
            } else if b[1] == b'S' {
                s_needle = Some(val);
            } else {
                g_needle = Some(val);
            }
            i += step;
            continue;
        }
        if b == b"--diff-filter" {
            let Some(v) = opt_part.get(i + 1) else {
                can_zero_exit = false;
                break;
            };
            can_zero_exit &= is_valid_df(v.as_encoded_bytes());
            i += 2;
            continue;
        }
        if let Some(df) = b.strip_prefix(b"--diff-filter=") {
            can_zero_exit &= is_valid_df(df);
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
            b"-s" | b"--no-patch" | b"--name-only" | b"--name-status" => {
                excl_fmt_mask |= if b == b"--name-only" {
                    2
                } else if b == b"--name-status" {
                    4
                } else {
                    1
                };
                can_zero_exit &= excl_fmt_mask.count_ones() <= 1;
            }
            b"--no-renames" => {
                // `diff_setup_done` retains `find_copies_harder` across `--no-renames`; keep `copy_count`.
                has_copy_flag = false;
                cli_no_renames = true;
            }
            _ if flag_in(b, SAFE_DIFF)
                || b.strip_prefix(b"-U")
                    .or_else(|| b.strip_prefix(b"--unified="))
                    .or_else(|| b.strip_prefix(b"--abbrev="))
                    .is_some_and(|d| is_ascii_digits_bounded(d, 6))
                || b.strip_prefix(b"--color=")
                    .is_some_and(|c| matches!(c, b"always" | b"auto" | b"never"))
                || b.strip_prefix(b"--diff-algorithm=")
                    .is_some_and(|a| flag_in(a, "patience minimal histogram myers default")) => {}
            b"-M" | b"--find-renames" => cli_no_renames = false,
            _ if b
                .strip_prefix(b"-M")
                .or_else(|| b.strip_prefix(b"--find-renames="))
                .is_some_and(is_pct_digits) =>
            {
                cli_no_renames = false
            }
            b"-B" | b"--break-rewrites" => has_break_rewrites = true,
            _ if b
                .strip_prefix(b"-B")
                .or_else(|| b.strip_prefix(b"--break-rewrites="))
                .is_some_and(is_valid_br) =>
            {
                has_break_rewrites = true
            }
            b"-C" | b"--find-copies" => {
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
            }) || b.strip_prefix(b"--find-copies=").is_some_and(is_pct_digits) =>
            {
                has_copy_flag = true;
                copy_count = copy_count.saturating_add(if b.starts_with(b"-CC") { 2 } else { 1 });
                cli_no_renames = false;
            }
            _ => can_zero_exit = false,
        }
        i += 1;
    }

    if can_zero_exit
        && (!is_dt || has_recursive)
        && let Some(rc) = try_pickaxe_zero_exit(
            bin,
            sp,
            (is_dt, post_dd, dd_pos, &revs),
            (s_needle, g_needle, pickaxe_regex, icase),
            (has_copy_flag, copy_count, cli_no_renames, has_break_rewrites),
        )
    {
        return Some(rc);
    }

    shareable.then(|| {
        report_executed_route("singleflight-diff");
        run_empty_tree_diff_singleflight(bin, raw)
    })
}
