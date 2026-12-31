//! Zero-spawn in-process Git ODB & ref plumbing accelerators (`rev-parse`, `symbolic-ref`,
//! `branch --show-current`, `show-ref`, `show`, `cat-file`, `ls-tree`, `log -1`, and `diff --name-*`).

use std::{
    collections::{BinaryHeap, HashMap},
    env,
    ffi::OsString,
    fs,
    io::IsTerminal,
    path::Path,
};

use crate::{cli, index, odb, stats};

use super::{
    ReadonlySplit, default_paginate_on_tty, emit_accel_raw_or_fallback, emit_oid_line,
    explicit_paginate_on_tty, finish_accel_code, flag_in, global_args_safe_for_odb_fast,
    open_index_or_autowarm, rev_may_name_a_file, split_at_dashdash, split_valid_dot_range,
};

#[inline]
fn finish_with_odb(odb: odb::GitOdb, res: Option<i32>) -> Option<i32> {
    if res.is_some() {
        std::mem::forget(odb);
    }
    res
}

#[inline]
fn emit_line_bytes(s: &[u8]) -> Option<i32> {
    let mut out = Vec::with_capacity(s.len() + 1);
    out.extend_from_slice(s);
    out.push(b'\n');
    emit_accel_raw_or_fallback(&out)
}

#[inline]
fn pager_cfg_blocks(repo: &index::RepoContext, global_args: &[OsString]) -> bool {
    repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(global_args)
}

fn resolve_colon_subpath(
    odb: &odb::GitOdb,
    root: &odb::Oid20,
    path_b: &[u8],
    precomp: bool,
    tree_only: bool,
) -> Option<odb::Oid20> {
    if (precomp && !path_b.is_ascii())
        || path_b.starts_with(b"/")
        || path_b.windows(2).any(|w| w == b"//")
    {
        return None;
    }
    let dir_only = tree_only || path_b.ends_with(b"/");
    let trimmed = path_b.strip_suffix(b"/").unwrap_or(path_b);
    if trimmed.is_empty() {
        return Some(*root);
    }
    let comps: Vec<&[u8]> = trimmed.split(|&x| x == b'/').collect();
    if comps.iter().any(|&c| c.is_empty() || c == b"." || c == b"..") {
        return None;
    }
    let (mode, oid) = odb.lookup_tree_path_entry(root, &comps, dir_only)??;
    (!odb::is_gitlink_mode(mode) && (!dir_only || odb::is_tree_mode(mode))).then_some(oid)
}

pub(super) fn try_accel_branch_show_current(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.has_env_gd_wt_or_nonbenign_c()
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || sp.rest.len() != 1
        || sp.rest[0].as_encoded_bytes() != b"--show-current"
    {
        return None;
    }
    let repo = sp.resolve_trusted_worktree_repo(git_bin)?;
    if repo.cfg.is_reftable || pager_cfg_blocks(&repo, &sp.global_args) {
        return None;
    }
    match repo.read_head_symref_target().ok()? {
        Some(full) => emit_line_bytes(full.strip_prefix("refs/heads/")?.as_bytes()),
        None => emit_accel_raw_or_fallback(b""),
    }
}

pub(super) fn try_accel_symbolic_ref(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.has_env_gd_wt_or_nonbenign_c() {
        return None;
    }
    let (mut quiet, mut want_short, mut target_arg) = (false, false, None);
    for a in sp.rest {
        match a.as_encoded_bytes() {
            b"-q" | b"--quiet" => quiet = true,
            b"--short" => want_short = true,
            b if !b.starts_with(b"-") && target_arg.is_none() => target_arg = Some(b),
            _ => return None,
        }
    }
    (target_arg == Some(b"HEAD")).then_some(())?;
    if !want_short && !quiet && global_args_safe_for_odb_fast(&sp.global_args) {
        let repo = sp.resolve_trusted_worktree_repo(git_bin)?;
        if repo.cfg.is_reftable || pager_cfg_blocks(&repo, &sp.global_args) {
            return None;
        }
        return emit_line_bytes(repo.read_head_symref_target().ok()??.as_bytes());
    }
    let repo = sp.resolve_trusted_refs_repo(git_bin, true)?;
    if repo.cfg.is_reftable
        || pager_cfg_blocks(&repo, &sp.global_args)
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    if let Some(full) = repo.read_head_symref_target().ok()? {
        let s = if want_short { repo.unambiguous_short_head_branch(&full)? } else { full };
        emit_line_bytes(s.as_bytes())
    } else if quiet && repo.head_oid.filter(|&o| o != odb::ZERO_OID).is_some() {
        finish_accel_code(stats::ROUTE_ACCEL_LOG, 1)
    } else {
        None
    }
}

pub(super) fn try_accel_show_ref(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.has_env_gd_wt_or_nonbenign_c() || !global_args_safe_for_odb_fast(&sp.global_args) {
        return None;
    }
    let (mut saw_verify, mut quiet, mut hash_only, mut saw_dd, mut target_ref) =
        (false, false, false, false, None::<&str>);
    for a in sp.rest {
        let b = a.as_encoded_bytes();
        if !saw_dd {
            match b {
                b"--" => saw_dd = true,
                b"--verify" => saw_verify = true,
                b"-q" | b"--quiet" => quiet = true,
                b"-s" | b"--hash" => hash_only = true,
                _ if b.starts_with(b"-") => return None,
                _ if target_ref.replace(std::str::from_utf8(b).ok()?).is_some() => return None,
                _ => {}
            }
        } else if target_ref.replace(std::str::from_utf8(b).ok()?).is_some() {
            return None;
        }
    }
    let ref_name = target_ref.filter(|r| {
        saw_verify
            && (*r == "HEAD" || r.starts_with("refs/"))
            && index::refs_is_valid_git_ref_name(r)
    })?;
    let repo = sp.resolve_trusted_refs_repo(git_bin, false)?;
    if repo.cfg.is_reftable
        || repo.cfg.index_off
        || pager_cfg_blocks(&repo, &sp.global_args)
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    match repo.resolve_exact_ref_unpeeled(ref_name) {
        Ok(Some(oid)) if oid != odb::ZERO_OID => {
            let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
            odb.read_object_header_info(&oid)?;
            if quiet {
                finish_accel_code(stats::ROUTE_ACCEL_LOG, 0)
            } else if hash_only {
                emit_oid_line(&oid)
            } else {
                let mut out = Vec::with_capacity(42 + ref_name.len());
                out.extend_from_slice(&odb::format_hex_oid(&oid));
                out.push(b' ');
                out.extend_from_slice(ref_name.as_bytes());
                out.push(b'\n');
                emit_accel_raw_or_fallback(&out)
            }
        }
        Ok(None) if quiet => finish_accel_code(stats::ROUTE_ACCEL_LOG, 1),
        _ => None,
    }
}

fn push_checked_os_line(out: &mut Vec<u8>, p: &Path, precompose: bool) -> Option<()> {
    let b = p.as_os_str().as_encoded_bytes();
    (!precompose || b.is_ascii()).then(|| {
        out.extend_from_slice(b);
        out.push(b'\n');
    })
}

/// Accepts only revision spellings `rev-parse` prints as exactly one object name.
fn plain_rev_spec(arg: &OsString) -> Option<&str> {
    std::str::from_utf8(arg.as_encoded_bytes()).ok().filter(|s| {
        !s.is_empty() && !s.starts_with([':', '^', '-']) && !s.contains("..") && !s.contains("@{")
    })
}

fn resolve_existing_rev(
    odb: &odb::GitOdb,
    repo: &index::RepoContext,
    spec: &str,
) -> Option<odb::Oid20> {
    let oid = match spec.split_once(':') {
        Some((rev, path)) => resolve_colon_subpath(
            odb,
            &repo.resolve_rev_to_tree_oid(odb, rev)?,
            path.as_bytes(),
            repo.cfg.effective_precompose_unicode(),
            false,
        )?,
        None => repo.resolve_rev_to_oid(odb, spec)?,
    };
    odb.object_exists_fast(&oid).then_some(oid)
}

/// Answers `rev-parse` worktree queries, `--abbrev-ref`/`--symbolic-full-name HEAD`, and plain
/// revisions, freely mixed, in one pass. Output is buffered in argument order and nothing is
/// written unless every argument resolves: stock Git prints the earlier lines before failing.
pub(super) fn try_accel_rev_parse(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    const KNOWN_FLAGS: &str = "--is-bare-repository --is-inside-work-tree --is-inside-git-dir \
        --is-shallow-repository --show-toplevel --show-prefix --show-cdup \
        --git-dir --git-common-dir --absolute-git-dir \
        --path-format=absolute --path-format=relative \
        --abbrev-ref --abbrev-ref=strict --abbrev-ref=loose --symbolic-full-name";
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NameMode {
        Oid,
        Full,
        Abbrev,
    }

    if sp.has_env_gd_wt_or_nonbenign_c() || sp.rest.is_empty() || sp.rest.len() > 40 {
        return None;
    }
    // `--short` implies `--verify`, which moves the single revision's line after all other output.
    if sp.rest.iter().any(|a| {
        let b = a.as_encoded_bytes();
        flag_in(b, "--verify -q --quiet --short") || b.starts_with(b"--short=")
    }) {
        return try_accel_rev_parse_single(git_bin, sp);
    }
    let mut has_rev = false;
    for a in sp.rest {
        if a.as_encoded_bytes().starts_with(b"-") {
            flag_in(a.as_encoded_bytes(), KNOWN_FLAGS).then_some(())?;
        } else {
            plain_rev_spec(a)?;
            has_rev = true;
        }
    }

    let repo = if has_rev {
        sp.resolve_trusted_refs_repo(git_bin, false)?
    } else {
        sp.resolve_trusted_worktree_repo(git_bin)?
    };
    if pager_cfg_blocks(&repo, &sp.global_args) || (has_rev && repo.has_ambiguous_head_ref()) {
        return None;
    }
    let (in_git, precomp) = (
        crate::sys::path_starts_with(&repo.work_base, &repo.git_dir),
        repo.cfg.effective_precompose_unicode(),
    );
    let canon_clean_cwd = || {
        env::current_dir().ok().is_some_and(|mut eff| {
            for step in sp.cwd_ov.iter().filter(|s| !s.is_empty()) {
                let p = Path::new(step);
                eff = if p.is_absolute() { p.to_path_buf() } else { eff.join(p) };
            }
            let norm: std::path::PathBuf = eff.components().collect();
            norm == repo.work_base && fs::canonicalize(&norm).ok().as_ref() == Some(&repo.work_base)
        })
    };
    let dot_git_matches = |wt: &Path| {
        let dg = wt.join(".git");
        fs::metadata(&dg).is_ok_and(|m| m.is_dir())
            && (repo.git_dir == dg || fs::canonicalize(&dg).ok().as_ref() == Some(&repo.git_dir))
    };
    let push_cdup = |out: &mut Vec<u8>, wt: &Path| -> Option<()> {
        for _ in 0..repo.work_base.strip_prefix(wt).ok()?.components().count() {
            out.extend_from_slice(b"../");
        }
        Some(())
    };
    let push_bool =
        |out: &mut Vec<u8>, v: bool| out.extend_from_slice(if v { b"true\n" } else { b"false\n" });

    let (mut path_abs, mut path_rel, mut name_mode) = (false, false, NameMode::Oid);
    let mut odb_slot: Option<odb::GitOdb> = None;
    let mut out = Vec::with_capacity(sp.rest.len() * 41);
    for arg in sp.rest {
        match arg.as_encoded_bytes() {
            b"--path-format=absolute" => (path_abs, path_rel) = (true, false),
            b"--path-format=relative" => (path_abs, path_rel) = (false, true),
            b"--symbolic-full-name" => {
                if name_mode == NameMode::Oid {
                    name_mode = NameMode::Full;
                }
            }
            b if b.starts_with(b"--abbrev-ref") => name_mode = NameMode::Abbrev,
            b"--is-bare-repository" => {
                if (repo.cfg.set_mask & cli::CFG_SET_BARE) == 0
                    && (in_git || repo.worktree_root.is_none())
                {
                    return None;
                }
                push_bool(&mut out, false);
            }
            b"--is-inside-git-dir" => push_bool(&mut out, in_git),
            b"--is-inside-work-tree" => {
                push_bool(&mut out, !in_git && repo.worktree_root.is_some())
            }
            b"--is-shallow-repository" => {
                let shallow_path = repo.common_git_dir.join("shallow");
                match fs::symlink_metadata(&shallow_path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        push_bool(&mut out, false)
                    }
                    Ok(m) if m.is_file() => {
                        let sb =
                            crate::sys::read_bounded_regular_file(&shallow_path, 4 << 20).ok()?;
                        let body = sb.strip_suffix(b"\n").filter(|b| !b.is_empty())?;
                        body.split(|&b| b == b'\n')
                            .all(|l| l.len() == 40 && l.iter().all(u8::is_ascii_hexdigit))
                            .then_some(())?;
                        push_bool(&mut out, true);
                    }
                    _ => return None,
                }
            }
            b"--show-toplevel" if !in_git && !cfg!(windows) && !path_rel => {
                push_checked_os_line(&mut out, repo.worktree_root.as_ref()?, precomp)?
            }
            b"--show-prefix" if !in_git && !cfg!(windows) => {
                let rb = repo
                    .work_base
                    .strip_prefix(repo.worktree_root.as_ref()?)
                    .ok()?
                    .as_os_str()
                    .as_encoded_bytes();
                (!precomp || rb.is_ascii()).then_some(())?;
                if !rb.is_empty() {
                    out.extend_from_slice(rb);
                    if !out.ends_with(b"/") {
                        out.push(b'/');
                    }
                }
                out.push(b'\n');
            }
            b"--show-cdup" if !in_git && !cfg!(windows) => {
                push_cdup(&mut out, repo.worktree_root.as_ref()?)?;
                out.push(b'\n');
            }
            b"--absolute-git-dir" if !cfg!(windows) && !path_rel => {
                push_checked_os_line(&mut out, &repo.git_dir, precomp)?
            }
            b"--git-dir"
                if !cfg!(windows) && !in_git && !path_rel && (path_abs || canon_clean_cwd()) =>
            {
                let wt = repo.worktree_root.as_ref()?;
                (!precomp || repo.git_dir.as_os_str().as_encoded_bytes().is_ascii())
                    .then_some(())?;
                if !path_abs && repo.work_base == *wt && dot_git_matches(wt) {
                    out.extend_from_slice(b".git\n");
                } else {
                    push_checked_os_line(&mut out, &repo.git_dir, precomp)?;
                }
            }
            b"--git-common-dir"
                if !cfg!(windows) && !in_git && !path_rel && (path_abs || canon_clean_cwd()) =>
            {
                let wt = repo.worktree_root.as_ref()?;
                (!precomp || repo.common_git_dir.as_os_str().as_encoded_bytes().is_ascii())
                    .then_some(())?;
                if !path_abs && repo.common_git_dir == repo.git_dir && dot_git_matches(wt) {
                    push_cdup(&mut out, wt)?;
                    out.extend_from_slice(b".git\n");
                } else {
                    push_checked_os_line(&mut out, &repo.common_git_dir, precomp)?;
                }
            }
            b if b.starts_with(b"-") => return None,
            b if name_mode != NameMode::Oid => {
                // Other revisions print a ref name, nothing, or an ambiguity error here.
                if !matches!(b, b"HEAD" | b"@") || rev_may_name_a_file(&repo.work_base, arg) {
                    return None;
                }
                let _ = repo.head_oid.filter(|&o| o != odb::ZERO_OID)?;
                let name = match repo.read_head_symref_target().ok()? {
                    Some(full) if name_mode == NameMode::Abbrev => {
                        repo.unambiguous_short_head_branch(&full)?
                    }
                    Some(full) => full,
                    None => "HEAD".to_string(),
                };
                out.extend_from_slice(name.as_bytes());
                out.push(b'\n');
            }
            b => {
                if repo.cfg.index_off || rev_may_name_a_file(&repo.work_base, arg) {
                    return None;
                }
                let oid = if matches!(b, b"HEAD" | b"@") {
                    repo.head_oid.filter(|&o| o != odb::ZERO_OID)?
                } else {
                    if odb_slot.is_none() {
                        if index::history_overridden_loose(&repo.common_git_dir) {
                            return None;
                        }
                        odb_slot = Some(odb::GitOdb::open_fast(&repo.common_git_dir)?);
                    }
                    resolve_existing_rev(odb_slot.as_ref()?, &repo, plain_rev_spec(arg)?)?
                };
                out.extend_from_slice(&odb::format_hex_oid(&oid));
                out.push(b'\n');
            }
        }
    }
    let res = emit_accel_raw_or_fallback(&out);
    match odb_slot {
        Some(odb) => finish_with_odb(odb, res),
        None => res,
    }
}

/// `rev-parse [--verify [-q]] [--short[=<n>]] <rev>`: one revision and no other queries.
fn try_accel_rev_parse_single(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    #[derive(Clone, Copy)]
    enum ShortMode {
        Default,
        Explicit(usize),
    }

    let (mut saw_verify, mut has_quiet, mut short_mode) = (false, false, None::<ShortMode>);
    let (rev_arg, flags) = sp.rest.split_last()?;
    let rev_str = plain_rev_spec(rev_arg)?;
    for a in flags {
        match a.as_encoded_bytes() {
            b"--verify" => saw_verify = true,
            b"-q" | b"--quiet" => has_quiet = true,
            b"--short" => short_mode = Some(ShortMode::Default),
            b => {
                let n_raw = b.strip_prefix(b"--short=")?;
                if n_raw.is_empty() || !n_raw.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let n = std::str::from_utf8(n_raw).ok()?.parse::<usize>().ok()?.clamp(4, 40);
                short_mode = Some(ShortMode::Explicit(n));
            }
        }
    }
    if has_quiet && !saw_verify {
        return None;
    }

    let repo = sp.resolve_trusted_refs_repo(git_bin, false)?;
    if repo.cfg.index_off
        || pager_cfg_blocks(&repo, &sp.global_args)
        || repo.has_ambiguous_head_ref()
        || (!saw_verify && rev_may_name_a_file(&repo.work_base, rev_arg))
    {
        return None;
    }
    if matches!(rev_str, "HEAD" | "@") && short_mode.is_none() && !repo.cfg.is_reftable {
        return emit_oid_line(&repo.head_oid.filter(|&o| o != odb::ZERO_OID)?);
    }
    if index::history_overridden_loose(&repo.common_git_dir) {
        return None;
    }
    let min_len_opt = match short_mode {
        None => None,
        Some(ShortMode::Explicit(n)) => Some(Some(n)),
        Some(ShortMode::Default) => Some(repo.effective_abbrev_min_len().ok()?),
    };

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let oid = resolve_existing_rev(&odb, &repo, rev_str)?;
    let res = match min_len_opt {
        Some(min_n) => emit_line_bytes(odb.abbreviate_oid(&oid, min_n)?.as_bytes()),
        None => emit_oid_line(&oid),
    };
    finish_with_odb(odb, res)
}

#[inline]
fn parse_log_max_count_64(nb: &[u8]) -> Option<usize> {
    if nb.is_empty() || nb.len() > 2 || !nb.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(nb).ok()?.parse::<usize>().ok().filter(|n| (1..=64).contains(n))
}

fn parse_commit_parents_from_raw(raw: &[u8]) -> Option<(Option<odb::Oid20>, bool)> {
    let (mut p0, mut is_merge) = (None, false);
    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix(b"parent ") {
            let oid = odb::parse_hex_oid(hex)?;
            if p0.is_none() {
                p0 = Some(oid);
            } else {
                is_merge = true;
            }
        }
    }
    Some((p0, is_merge))
}

/// Lists `exclude..include` in stock `git log` order when that order is provably newest-first:
/// every visited child must be strictly newer than its parents and no two listed commits may share
/// a timestamp. Defers on clock skew, ties, more than `max_listed` results, or a walk over 512.
fn range_commits_by_date(
    odb: &odb::GitOdb,
    exclude: odb::Oid20,
    include: odb::Oid20,
    max_listed: usize,
) -> Option<Vec<odb::Oid20>> {
    const MAX_VISITED: usize = 512;
    // Once only excluded commits remain, Git looks at 5 more for late skew; look a little further.
    const SLOP: usize = 8;
    let mut nodes = HashMap::<odb::Oid20, (odb::FullCommitMeta, bool)>::with_capacity(64);
    let mut queue = BinaryHeap::new();
    for (oid, excluded) in [(include, false), (exclude, true)] {
        let meta = odb.read_commit_meta_only(&oid)?;
        queue.push((meta.commit_time, oid));
        nodes.insert(oid, (meta, excluded));
    }
    let (mut listed, mut last_listed_ts) = (Vec::new(), None::<u64>);
    let (mut pending_listed, mut slop) = (1usize, SLOP);
    while let Some((ts, oid)) = queue.pop() {
        let (meta, excluded) = nodes.get(&oid)?;
        let excluded = *excluded;
        let parents: Vec<odb::Oid20> = if meta.extra_parents {
            odb.read_all_parents_and_tree(&oid)?.1
        } else {
            [meta.p0, meta.p1].into_iter().flatten().collect()
        };
        if !excluded {
            pending_listed -= 1;
            if last_listed_ts == Some(ts) || listed.len() >= max_listed {
                return None;
            }
            last_listed_ts = Some(ts);
            listed.push(oid);
        } else if pending_listed == 0 && last_listed_ts.is_none_or(|t| ts < t) {
            if slop == 0 {
                break;
            }
            slop -= 1;
        }
        for p in parents {
            if let Some((p_meta, p_excluded)) = nodes.get_mut(&p) {
                if p_meta.commit_time >= ts {
                    return None;
                }
                // Strictly older than its child, so `p` is still queued.
                if excluded && !*p_excluded {
                    *p_excluded = true;
                    pending_listed -= 1;
                }
            } else {
                let p_meta = odb.read_commit_meta_only(&p)?;
                if p_meta.commit_time >= ts || nodes.len() >= MAX_VISITED {
                    return None;
                }
                pending_listed += usize::from(!excluded);
                queue.push((p_meta.commit_time, p));
                nodes.insert(p, (p_meta, excluded));
            }
        }
    }
    Some(listed)
}

/// Walks the top `k` commits from `start` in Git's streaming `commit_time` priority-queue order
/// (`revs->limited == 0`), deferring only if two concurrent frontier commits tie on `commit_time`.
fn top_k_commits_by_date(
    odb: &odb::GitOdb,
    start: odb::Oid20,
    k: usize,
) -> Option<Vec<odb::Oid20>> {
    let start_meta = odb.read_commit_meta_only(&start)?;
    let mut seen = std::collections::HashSet::with_capacity(k.saturating_mul(2));
    let mut queue = BinaryHeap::with_capacity(16);
    seen.insert(start);
    queue.push((start_meta.commit_time, start));
    let mut out = Vec::with_capacity(k);
    while let Some((ts, oid)) = queue.pop() {
        if queue.peek().is_some_and(|&(next_ts, _)| next_ts == ts) {
            return None;
        }
        out.push(oid);
        if out.len() >= k {
            break;
        }
        let meta = odb.read_commit_meta_only(&oid)?;
        let parents: Vec<odb::Oid20> = if meta.extra_parents {
            odb.read_all_parents_and_tree(&oid)?.1
        } else {
            [meta.p0, meta.p1].into_iter().flatten().collect()
        };
        for p in parents {
            if seen.insert(p) {
                let pm = odb.read_commit_meta_only(&p)?;
                queue.push((pm.commit_time, p));
            }
        }
    }
    Some(out)
}

/// First `k` commits of a merge-free history that changed the single file or symlink `path`.
///
/// Defers (`None`) on any merge it reaches, on directories and submodules (whose TREESAME rules
/// are richer than an OID comparison), on unreadable objects, and past 12 unindexed steps (or 32
/// `.zgidx` Bloom jumps).
fn linear_path_log_commits(
    git_bin: &Path,
    repo: &index::RepoContext,
    odb: &odb::GitOdb,
    tip: odb::Oid20,
    path: &[u8],
    ps: &index::PathSet,
    k: usize,
) -> Option<Vec<odb::Oid20>> {
    let comps: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    let entry_in = |tree: &odb::Oid20| -> Option<Option<(u32, odb::Oid20)>> {
        let e = odb.lookup_tree_path_entry(tree, &comps, false)?;
        e.is_none_or(|(m, _)| matches!(m & 0o170000, 0o100000 | 0o120000)).then_some(e)
    };
    let mut mapped_opt: Option<Option<index::MappedIndex>> = None;
    let mut cur = tip;
    let mut cached_cur: Option<(odb::FullCommitMeta, Option<(u32, odb::Oid20)>)> = None;
    let mut hits = Vec::with_capacity(k);
    for step in 0..32usize {
        if step >= 3 {
            let mapped =
                mapped_opt.get_or_insert_with(|| open_index_or_autowarm(git_bin, repo)).as_ref();
            if let Some(m) = mapped {
                if let Some(cid) = m.lookup_oid(&cur) {
                    let (jumped_cid, _) = m.jump_untouched_p0_chain_no_merges(cid, None, ps)?;
                    if jumped_cid != cid {
                        cur = m.checked_oid_at(jumped_cid)?;
                        cached_cur = None;
                    }
                }
            } else if step >= 12 {
                return None;
            }
        }
        let (meta, entry) = match cached_cur.take() {
            Some((m, e)) => (m, e),
            None => {
                let m = odb.read_commit_meta_only(&cur)?;
                if m.p1.is_some() || m.extra_parents {
                    return None;
                }
                let e = entry_in(&m.tree)?;
                (m, e)
            }
        };
        if meta.p1.is_some() || meta.extra_parents {
            return None;
        }
        let Some(p0) = meta.p0 else {
            if entry.is_some() {
                hits.push(cur);
            }
            return Some(hits);
        };
        let p0_meta = odb.read_commit_meta_only(&p0)?;
        if p0_meta.tree == meta.tree {
            if p0_meta.p1.is_some() || p0_meta.extra_parents {
                return None;
            }
            cur = p0;
            cached_cur = Some((p0_meta, entry));
            continue;
        }
        let parent_entry = entry_in(&p0_meta.tree)?;
        if entry != parent_entry {
            hits.push(cur);
            if hits.len() >= k {
                return Some(hits);
            }
        }
        if p0_meta.p1.is_some() || p0_meta.extra_parents {
            return None;
        }
        cur = p0;
        cached_cur = Some((p0_meta, parent_entry));
    }
    None
}

pub(super) fn try_accel_commit_show_or_log1(
    git_bin: &Path,
    sp: &ReadonlySplit<'_>,
    is_log: bool,
) -> Option<i32> {
    const OTHER_DIFF_EN: &str = "-p -u --patch --stat --numstat --raw --shortstat --summary";
    const BENIGN: &str = "--no-notes --no-ext-diff --no-textconv";
    if sp.saw_nonbenign_dash_c
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
    {
        return None;
    }

    let (mut suppress_diff, mut max_count, mut had_dashdash) =
        (is_log, (!is_log).then_some(1usize), false);
    let mut path_arg = None;
    let (
        mut saw_s_flag,
        mut want_no,
        mut want_ns,
        mut other_diff,
        mut cli_no_renames,
        mut saw_root,
        mut first_parent,
        mut oneline_mode,
        mut saw_custom_fmt,
    ) = (false, false, false, false, false, false, false, false, false);
    let (
        mut cli_show_sig,
        mut cli_mailmap,
        mut cli_decorate,
        mut cli_color,
        mut cli_abbrev_commit,
        mut fmt_raw,
        mut cli_date,
        mut rev_arg,
    ) = (None, None, None, None, None, None, None, None);

    let mut i = 0usize;
    while i < sp.rest.len() {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"--" {
            path_arg = match &sp.rest[i + 1..] {
                [] => None,
                [p] if is_log => Some(p),
                _ => return None,
            };
            had_dashdash = true;
            break;
        }
        match b {
            b"-s" | b"--no-patch" => {
                (suppress_diff, saw_s_flag, other_diff) = (true, true, false);
            }
            b"--name-only" if !is_log => (suppress_diff, want_no) = (false, true),
            b"--name-status" if !is_log => (suppress_diff, want_ns) = (false, true),
            b"--no-renames" if !is_log => cli_no_renames = true,
            b"--root" if !is_log => saw_root = true,
            _ if !is_log && flag_in(b, OTHER_DIFF_EN) => {
                (suppress_diff, other_diff) = (false, true);
            }
            b"--no-show-signature" => cli_show_sig = Some(false),
            b"--no-mailmap" | b"--no-use-mailmap" => cli_mailmap = Some(false),
            b"--mailmap" | b"--use-mailmap" => cli_mailmap = Some(true),
            b"--no-decorate" | b"--decorate=no" => cli_decorate = Some(false),
            b"--no-color" | b"--color=never" => cli_color = Some(false),
            b"--color=auto" => cli_color = None,
            b"--color" | b"--color=always" => cli_color = Some(true),
            b"--no-abbrev-commit" => cli_abbrev_commit = Some(false),
            b"--abbrev-commit" => cli_abbrev_commit = Some(true),
            b"--first-parent" if is_log => first_parent = true,
            b"--oneline" => {
                if saw_custom_fmt {
                    return None;
                }
                oneline_mode = true;
                cli_abbrev_commit = Some(true);
            }
            _ if flag_in(b, BENIGN) => {}
            b"-n" | b"--max-count" if is_log => {
                let k = parse_log_max_count_64(sp.rest.get(i + 1)?.as_encoded_bytes())?;
                max_count = Some(k);
                i += 2;
                continue;
            }
            _ if is_log
                && (b.starts_with(b"-n")
                    || b.starts_with(b"--max-count=")
                    || (b.len() > 1 && b[0] == b'-' && b[1..].iter().all(u8::is_ascii_digit))) =>
            {
                let nb = b
                    .strip_prefix(b"-n")
                    .or_else(|| b.strip_prefix(b"--max-count="))
                    .unwrap_or(&b[1..]);
                (!nb.is_empty()).then_some(())?;
                max_count = Some(parse_log_max_count_64(nb)?);
            }
            b"--date" => {
                let spec = sp.rest.get(i + 1)?.as_encoded_bytes();
                cli_date = Some(odb::CommitDateMode::from_cli(spec)?);
                i += 2;
                continue;
            }
            _ if b.starts_with(b"--date=") => {
                cli_date = Some(odb::CommitDateMode::from_cli(&b[b"--date=".len()..])?);
            }
            _ if b.starts_with(b"--format=") || b.starts_with(b"--pretty=") => {
                let spec = b.strip_prefix(b"--format=").or_else(|| b.strip_prefix(b"--pretty="))?;
                if spec == b"oneline" {
                    if saw_custom_fmt {
                        return None;
                    }
                    oneline_mode = true;
                } else {
                    if oneline_mode {
                        return None;
                    }
                    saw_custom_fmt = true;
                    fmt_raw = Some(spec);
                }
            }
            _ if b.starts_with(b"-") || rev_arg.is_some() => return None,
            _ => rev_arg = Some(&sp.rest[i]),
        }
        i += 1;
    }

    if saw_s_flag && (want_no || want_ns) {
        return None;
    }
    let want_names_diff = !suppress_diff && !is_log && !other_diff && (want_no != want_ns);
    if (!suppress_diff && !want_names_diff)
        || (want_names_diff
            && (oneline_mode
                || explicit_paginate_on_tty(&sp.global_args)
                || env::var_os("GIT_EXTERNAL_DIFF").is_some()
                || env::var_os("GIT_PAGER_IN_USE").is_some()))
    {
        return None;
    }

    let range_spec = if is_log {
        if let Some(r) = rev_arg {
            let rs = r.to_str()?;
            if rs.contains("...") {
                return None;
            }
            split_valid_dot_range(rs).filter(|(_, _, is_sym)| !*is_sym).map(|(l, r, _)| (l, r))
        } else {
            None
        }
    } else {
        None
    };

    if is_log && max_count.is_none() && range_spec.is_none() {
        return None;
    }
    if path_arg.is_some()
        && (first_parent
            || range_spec.is_some()
            || rev_arg.is_some_and(|r| r.as_encoded_bytes().windows(2).any(|w| w == b".."))
            || !max_count.is_some_and(|k| (1..=8).contains(&k)))
    {
        return None;
    }

    let (pattern, use_term) = if oneline_mode {
        (b"" as &[u8], true)
    } else {
        let raw_spec = fmt_raw?;
        if let Some(p) = raw_spec.strip_prefix(b"format:") {
            (p, false)
        } else if let Some(p) = raw_spec.strip_prefix(b"tformat:") {
            (p, true)
        } else if raw_spec.is_empty() || raw_spec.contains(&b'%') {
            (raw_spec, true)
        } else {
            return None;
        }
    };

    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.custom_log_encoding
        || repo.cfg.has_unsafe_pretty
        || cli_show_sig.unwrap_or(repo.cfg.log_show_signature)
        || index::history_overridden_loose(&repo.common_git_dir)
        || match rev_arg {
            None => repo.has_ambiguous_head_ref(),
            Some(r) => {
                (r.as_encoded_bytes() == b"HEAD" && repo.has_ambiguous_head_ref())
                    || (!had_dashdash && rev_may_name_a_file(&repo.work_base, r))
            }
        }
    {
        return None;
    }

    let (eff_pattern, eff_use_term): (&[u8], bool) = if oneline_mode {
        let stdout_tty =
            std::io::stdout().is_terminal() || env::var_os("GIT_PAGER_IN_USE").is_some();
        if cli_decorate != Some(false) && (stdout_tty || repo.log_decorate_always()) {
            return None;
        }
        let color_active = match cli_color {
            Some(b) => b,
            None => repo.cfg.color_always() || stdout_tty,
        };
        if color_active {
            return None;
        }
        let want_abbrev =
            cli_abbrev_commit.unwrap_or_else(|| repo.log_abbrev_commit().unwrap_or(false));
        (if want_abbrev { b"%h %s" } else { b"%H %s" }, true)
    } else {
        (pattern, use_term)
    };

    let abbrev_min = match repo.effective_abbrev_min_len() {
        Ok(v) => v,
        Err(()) => {
            if eff_pattern.windows(2).any(|w| matches!(w, b"%h" | b"%t" | b"%p")) {
                return None;
            }
            None
        }
    };

    let has_shallow = repo.common_git_dir.join("shallow").exists();
    if has_shallow && (range_spec.is_some() || path_arg.is_some() || max_count.unwrap_or(1) > 1) {
        return None;
    }
    let exact_path = match path_arg {
        None => None,
        Some(p) => {
            let ps = index::PathSet::compile_raw(&sp.global_args, std::slice::from_ref(p), &repo)?;
            match ps.exact_repo_paths()?.as_slice() {
                [(path, false)] => Some((path.clone(), ps)),
                _ => return None,
            }
        }
    };

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let read_commit = |oid: odb::Oid20| -> Option<(odb::Oid20, std::sync::Arc<Vec<u8>>)> {
        let (k, b) = odb.read_object(&oid)?;
        (k == odb::ObjKind::Commit).then_some((oid, b))
    };
    let resolve_commit_oid = |rev_str: &str| -> Option<odb::Oid20> {
        let oid0 = repo.resolve_rev_to_oid(&odb, rev_str)?;
        let (kind0, _) = odb.read_object_header_info(&oid0)?;
        if kind0 == odb::ObjKind::Commit {
            Some(oid0)
        } else if is_log && kind0 == odb::ObjKind::Tag {
            let p = odb.peel_any_tag(&oid0)?;
            (odb.read_object_header_info(&p)?.0 == odb::ObjKind::Commit).then_some(p)
        } else {
            None
        }
    };

    let mut commits: Vec<(odb::Oid20, std::sync::Arc<Vec<u8>>)> = Vec::new();
    if let Some((lhs, rhs)) = range_spec {
        let oid_a = resolve_commit_oid(lhs)?;
        let oid_b = resolve_commit_oid(rhs)?;
        if oid_a == oid_b {
            return finish_with_odb(odb, emit_accel_raw_or_fallback(b""));
        }
        let max_out = max_count.unwrap_or(64);
        // A merge-free (or `--first-parent`) chain down to `A` has one possible order.
        let linear_chain = || {
            let (mut chain, mut cur) = (Vec::new(), oid_b);
            for step in 0..128usize {
                if cur == oid_a {
                    return Some(chain);
                }
                if max_count.is_none() && step >= 64 {
                    return None;
                }
                let (p0, is_merge) = if step < max_out {
                    let (c_oid, raw) = read_commit(cur)?;
                    let res = parse_commit_parents_from_raw(&raw)?;
                    chain.push((c_oid, raw));
                    res
                } else {
                    let meta = odb.read_commit_meta_only(&cur)?;
                    (meta.p0, meta.p1.is_some() || meta.extra_parents)
                };
                if !first_parent && is_merge {
                    return None;
                }
                cur = p0?;
            }
            None
        };
        commits = match linear_chain() {
            Some(chain) => chain,
            None if first_parent => return None,
            None => {
                let max_listed = if max_count.is_none() { 64 } else { usize::MAX };
                let mut listed = range_commits_by_date(&odb, oid_a, oid_b, max_listed)?;
                listed.truncate(max_out);
                // An excluded commit older than the date walk looked could still reach a listed
                // one; the generation-ordered painter settles membership and defers on skew.
                let mut painter = odb::CommitGraphPainter::new(&odb)?;
                let (_, exact) = painter.count_range(&oid_b, Some(&oid_a), false, false)?;
                if listed.len() != usize::try_from(exact).ok()?.min(max_out)
                    || !listed.iter().all(|c| painter.is_ancestor(c, &oid_a) == Some(false))
                {
                    return None;
                }
                listed.into_iter().map(read_commit).collect::<Option<Vec<_>>>()?
            }
        };
    } else if let Some((path, ps)) = &exact_path {
        let first_oid = match rev_arg {
            None => {
                let h = repo.head_oid.filter(|&h| h != odb::ZERO_OID)?;
                (odb.read_object_header_info(&h)?.0 == odb::ObjKind::Commit).then_some(h)?
            }
            Some(r) => resolve_commit_oid(r.to_str()?)?,
        };
        commits = linear_path_log_commits(
            git_bin,
            &repo,
            &odb,
            first_oid,
            path,
            ps,
            max_count.unwrap_or(1),
        )?
        .into_iter()
        .map(read_commit)
        .collect::<Option<Vec<_>>>()?;
    } else {
        let first = match rev_arg {
            None => read_commit(repo.head_oid.filter(|&h| h != odb::ZERO_OID)?)?,
            Some(r) => {
                let rev_str = r.to_str()?;
                let oid0 = repo.resolve_rev_to_oid(&odb, rev_str)?;
                let (kind0, bytes0) = odb.read_object(&oid0)?;
                if kind0 == odb::ObjKind::Commit {
                    (oid0, bytes0)
                } else if is_log && kind0 == odb::ObjKind::Tag {
                    read_commit(repo.resolve_rev_to_oid(&odb, &format!("{rev_str}^{{commit}}"))?)?
                } else {
                    return None;
                }
            }
        };
        let k = max_count.unwrap_or(1);
        let first_oid = first.0;
        commits.push(first);
        while commits.len() < k {
            let (p0, is_merge) = parse_commit_parents_from_raw(&commits.last()?.1)?;
            if !first_parent && is_merge {
                commits = top_k_commits_by_date(&odb, first_oid, k)?
                    .into_iter()
                    .map(read_commit)
                    .collect::<Option<Vec<_>>>()?;
                break;
            }
            let Some(next) = p0 else { break };
            commits.push(read_commit(next)?);
        }
    }

    // Stock `git` refuses to show a commit whose root tree is gone; `show` also parses the root
    // tree and every parent's tree (even under `-s`), and `log` calls `process_parents` on every
    // emitted commit.
    let parent_trees_exist = |oid: &odb::Oid20| {
        odb.read_all_parents_and_tree(oid).is_some_and(|(_, parents)| {
            parents
                .iter()
                .all(|p| odb.read_tree_oid_fast(p).is_some_and(|t| is_valid_tree(&odb, &t)))
        })
    };
    let walked_parents_exist = |oid: &odb::Oid20, raw: &[u8]| {
        if odb.is_shallow_boundary(oid) {
            return true;
        }
        for line in raw.split(|&b| b == b'\n') {
            if line.is_empty() {
                break;
            }
            if let Some(hex) = line.strip_prefix(b"parent ") {
                let Some(p_oid) = odb::parse_hex_oid(hex) else { return false };
                if odb.read_commit_meta_only(&p_oid).is_none() {
                    return false;
                }
                if first_parent {
                    break;
                }
            }
        }
        true
    };
    if !commits.iter().all(|(oid, raw)| {
        commit_root_tree_ok(&odb, raw, !is_log)
            && if is_log { walked_parents_exist(oid, raw) } else { parent_trees_exist(oid) }
    }) {
        return None;
    }

    let allow_parents = !has_shallow;
    let allow_ident = !cli_mailmap.unwrap_or(!repo.cfg.log_mailmap_off)
        || (!repo.cfg.has_mailmap_cfg
            && !repo.cfg.is_bare
            && !repo.cfg.has_custom_worktree
            && repo.worktree_root.as_ref().is_some_and(|wt| {
                matches!(wt.join(".mailmap").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            }));

    // A configured `log.date` may name a style only stock Git renders; `--date` overrides it.
    let date_mode =
        cli_date.or((!repo.cfg.has_log_date_cfg).then_some(odb::CommitDateMode::Normal));

    let mut rendered = Vec::with_capacity(commits.len().saturating_mul(64));
    for (idx, (commit_oid, raw_bytes)) in commits.iter().enumerate() {
        if !eff_use_term && idx > 0 {
            rendered.push(b'\n');
        }
        let chunk = odb::format_raw_commit_pretty(
            &odb,
            commit_oid,
            raw_bytes,
            eff_pattern,
            eff_use_term,
            allow_parents,
            allow_ident,
            abbrev_min,
            date_mode,
        )?;
        rendered.extend_from_slice(&chunk);
    }

    if want_names_diff {
        if repo.cfg.color_always() || repo.cfg.submodule_recurse {
            return None;
        }
        let commit_oid = &commits.first()?.0;
        let (meta, parent_tree) = odb.read_commit_full(commit_oid)?;
        if meta.p1.is_some() || meta.extra_parents {
            return None;
        }
        if !(parent_tree.is_none() && repo.cfg.log_show_root_false && !saw_root) {
            let diff_bytes = render_tree_diff_names(
                &odb,
                &repo,
                parent_tree.as_ref(),
                Some(&meta.tree),
                None,
                (want_ns, false, cli_no_renames),
            )?;
            if !diff_bytes.is_empty() {
                if !eff_pattern.is_empty() {
                    rendered.push(b'\n');
                }
                rendered.extend_from_slice(&diff_bytes);
            }
        }
    }
    finish_with_odb(odb, emit_accel_raw_or_fallback(&rendered))
}

pub(super) fn try_accel_ls_tree(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || env::var_os("GIT_WORK_TREE").is_some()
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
    {
        return None;
    }

    let (mut recurse, mut only_trees, mut show_t, mut name_only, mut nul_term, mut full_tree) =
        (false, false, false, false, false, false);
    let (mut name_only_flags, mut tree_arg) = (0u8, None::<&OsString>);
    for (i, arg) in sp.rest.iter().enumerate() {
        let b = arg.as_encoded_bytes();
        if b == b"--" {
            (i + 1 == sp.rest.len()).then_some(())?;
            break;
        }
        match b {
            b"--name-only" | b"--name-status" => {
                name_only_flags += 1;
                (name_only_flags <= 1).then_some(())?;
                name_only = true;
            }
            b"--full-name" => {}
            b"--full-tree" => full_tree = true,
            _ if b.starts_with(b"-")
                && !b.starts_with(b"--")
                && b.len() > 1
                && b[1..].iter().all(|c| matches!(c, b'r' | b'd' | b't' | b'z')) =>
            {
                for &c in &b[1..] {
                    recurse |= c == b'r';
                    only_trees |= c == b'd';
                    show_t |= c == b't';
                    nul_term |= c == b'z';
                }
            }
            _ if b.starts_with(b"-") || tree_arg.is_some() => return None,
            _ => tree_arg = Some(arg),
        }
    }
    let spec_str = tree_arg?.to_str().filter(|s| !s.is_empty())?;
    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.has_ambiguous_head_ref()
        || repo.cfg.has_custom_worktree
        || (!full_tree && !repo.cfg.is_bare && repo.worktree_root.as_ref() != Some(&repo.work_base))
    {
        return None;
    }

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let resolve_tree_part = |r: &str| {
        repo.resolve_rev_to_oid(
            &odb,
            &if r.ends_with("^{tree}") { r.to_string() } else { format!("{r}^{{tree}}") },
        )
    };
    let target_tree = if let Some((rev_part, path_part)) = spec_str.split_once(':') {
        (!rev_part.is_empty()).then_some(())?;
        let root_tree = resolve_tree_part(rev_part)?;
        resolve_colon_subpath(
            &odb,
            &root_tree,
            path_part.as_bytes(),
            repo.cfg.effective_precompose_unicode(),
            true,
        )?
    } else {
        resolve_tree_part(spec_str)?
    };

    let opts = odb::LsTreeOpts {
        recurse,
        only_trees,
        show_trees_on_recurse: show_t,
        name_only,
        nul_term,
        max_entries: 262_144,
    };
    let rendered = odb.render_ls_tree(&target_tree, opts)?;
    finish_with_odb(odb, emit_accel_raw_or_fallback(&rendered))
}

fn parse_stage0_index_spec(spec_b: &[u8]) -> Option<&[u8]> {
    let path_b = if let Some(p) = spec_b.strip_prefix(b":0:") {
        p
    } else {
        let rest = spec_b.strip_prefix(b":")?;
        if rest.is_empty()
            || rest.starts_with(b":")
            || rest.starts_with(b"/")
            || rest.starts_with(b".")
            || matches!(rest.get(0..2), Some([b'0'..=b'9', b':']))
        {
            return None;
        }
        rest
    };
    if path_b.is_empty()
        || path_b.starts_with(b"/")
        || path_b.starts_with(b"!")
        || path_b.starts_with(b"^")
        || path_b.ends_with(b"/")
        || path_b.windows(2).any(|w| w == b"//")
        || path_b.split(|&c| c == b'/').any(|c| c.is_empty() || c == b"." || c == b"..")
    {
        return None;
    }
    Some(path_b)
}

pub(super) fn try_accel_blob_show(
    git_bin: &Path,
    sp: &ReadonlySplit<'_>,
    is_cat_file: bool,
) -> Option<i32> {
    if sp.saw_nonbenign_dash_c || env::var_os("GIT_ATTR_SOURCE").is_some() {
        return None;
    }
    let (mode_b, spec_os) = if is_cat_file {
        if sp.rest.len() != 2 || explicit_paginate_on_tty(&sp.global_args) {
            return None;
        }
        let mode = sp.rest[0].as_encoded_bytes();
        flag_in(mode, "-e -t -s -p blob tree commit tag").then(|| (mode, &sp.rest[1]))?
    } else {
        (sp.rest.len() == 1 && !default_paginate_on_tty(&sp.global_args))
            .then(|| (b"show".as_slice(), &sp.rest[0]))?
    };

    let spec_b = spec_os.as_encoded_bytes();
    if spec_b.is_empty() || spec_b.starts_with(b"-") || (!is_cat_file && !spec_b.contains(&b':')) {
        return None;
    }
    let index_path =
        if spec_b.starts_with(b":") { Some(parse_stage0_index_spec(spec_b)?) } else { None };

    if is_cat_file
        && mode_b == b"blob"
        && !spec_b.contains(&b':')
        && let Some(blob_oid) = odb::parse_hex_oid(spec_b)
        && let Ok(spec_str) = std::str::from_utf8(spec_b)
    {
        let repo = sp.resolve_trusted_repo(git_bin)?;
        if repo.cfg.index_off
            || pager_cfg_blocks(&repo, &sp.global_args)
            || repo.has_ambiguous_head_ref()
            || repo.has_any_dwim_ref_for(spec_str)
        {
            return None;
        }
        let odb = odb::GitOdb::open_fast_blobs_only(&repo.common_git_dir)?;
        let odb::ReadObjOutcome::Data(odb::ObjKind::Blob, bytes) =
            odb.read_object_bounded(&blob_oid, 64 * 1024 * 1024)
        else {
            return None;
        };
        return finish_with_odb(odb, emit_accel_raw_or_fallback(&bytes));
    }

    let repo = sp.resolve_trusted_repo(git_bin)?;
    let literal_file_collision = if index_path.is_some() {
        #[cfg(windows)]
        {
            false
        }
        #[cfg(not(windows))]
        {
            !matches!(
                repo.work_base.join(spec_os).symlink_metadata(),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)
            )
        }
    } else {
        rev_may_name_a_file(&repo.work_base, spec_os)
    };
    if repo.cfg.index_off
        || pager_cfg_blocks(&repo, &sp.global_args)
        || repo.has_ambiguous_head_ref()
        || (!is_cat_file && (repo.cfg.has_unsafe_pretty || literal_file_collision))
    {
        return None;
    }

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let target_oid = if let Some(idx_p) = index_path {
        if repo.cfg.passthrough_only
            || repo.cfg.is_bare
            || repo.cfg.has_custom_worktree
            || (repo.cfg.effective_precompose_unicode() && !idx_p.is_ascii())
        {
            return None;
        }
        repo.dircache_stage0_oid_for_path(idx_p)?
    } else if let Some(colon) = spec_b.iter().position(|&b| b == b':') {
        (colon > 0).then_some(())?;
        let root_tree =
            repo.resolve_rev_to_tree_oid(&odb, std::str::from_utf8(&spec_b[..colon]).ok()?)?;
        resolve_colon_subpath(
            &odb,
            &root_tree,
            &spec_b[colon + 1..],
            repo.cfg.effective_precompose_unicode(),
            false,
        )?
    } else if is_cat_file {
        repo.resolve_rev_to_oid(&odb, std::str::from_utf8(spec_b).ok()?)?
    } else {
        return None;
    };

    let obj_kind_label = |k: odb::ObjKind| -> &'static [u8] {
        match k {
            odb::ObjKind::Blob => b"blob\n",
            odb::ObjKind::Tree => b"tree\n",
            odb::ObjKind::Commit => b"commit\n",
            odb::ObjKind::Tag => b"tag\n",
        }
    };

    if is_cat_file && mode_b == b"-e" {
        return odb
            .object_exists_fast(&target_oid)
            .then(|| finish_with_odb(odb, finish_accel_code(stats::ROUTE_ACCEL_LOG, 0)))?;
    }
    if is_cat_file
        && matches!(mode_b, b"-t" | b"-s")
        && let Some((lkind, lsz)) = odb.read_object_header_info(&target_oid)
    {
        let res = if mode_b == b"-t" {
            emit_accel_raw_or_fallback(obj_kind_label(lkind))
        } else {
            emit_accel_raw_or_fallback(format!("{lsz}\n").as_bytes())
        };
        return finish_with_odb(odb, res);
    }

    let odb::ReadObjOutcome::Data(kind, bytes) =
        odb.read_object_bounded(&target_oid, 64 * 1024 * 1024)
    else {
        return None;
    };
    let res = match (mode_b, kind) {
        (b"show", odb::ObjKind::Blob) => emit_accel_raw_or_fallback(&bytes),
        (b"show", odb::ObjKind::Tree) => {
            if repo.cfg.color_always()
                || std::io::stdout().is_terminal()
                || env::var_os("GIT_PAGER_IN_USE").is_some()
            {
                return None;
            }
            emit_accel_raw_or_fallback(&odb::GitOdb::render_tree_entries(&bytes, Some(spec_b))?)
        }
        (b"-e", _) => finish_accel_code(stats::ROUTE_ACCEL_LOG, 0),
        (b"-t", _) => emit_accel_raw_or_fallback(obj_kind_label(kind)),
        (b"-s", _) => emit_accel_raw_or_fallback(format!("{}\n", bytes.len()).as_bytes()),
        (b"blob", odb::ObjKind::Blob)
        | (b"tree", odb::ObjKind::Tree)
        | (b"commit", odb::ObjKind::Commit)
        | (b"tag", odb::ObjKind::Tag)
        | (b"-p", odb::ObjKind::Blob | odb::ObjKind::Commit | odb::ObjKind::Tag) => {
            emit_accel_raw_or_fallback(&bytes)
        }
        (b"-p", odb::ObjKind::Tree) => {
            emit_accel_raw_or_fallback(&odb::GitOdb::render_tree_entries(&bytes, None)?)
        }
        _ => return None,
    };
    finish_with_odb(odb, res)
}

/// Whether a raw commit's root tree is present (and fully parseable when `full_parse` is set, as
/// required by `git show`). Stock `git` hard-codes the empty tree.
fn commit_root_tree_ok(odb: &odb::GitOdb, raw_commit: &[u8], full_parse: bool) -> bool {
    raw_commit.strip_prefix(b"tree ").and_then(|r| odb::parse_hex_oid(r.get(..40)?)).is_some_and(
        |t| {
            if full_parse {
                is_valid_tree(odb, &t)
            } else {
                t == odb::EMPTY_TREE_OID
                    || matches!(odb.read_object_header_info(&t), Some((odb::ObjKind::Tree, _)))
            }
        },
    )
}

fn is_valid_tree(odb: &odb::GitOdb, oid: &odb::Oid20) -> bool {
    *oid == odb::EMPTY_TREE_OID
        || matches!(odb.read_object(oid), Some((odb::ObjKind::Tree, ref b)) if parse_sorted_tree(b).is_some())
}

struct RawTreeEntry<'a> {
    name: &'a [u8],
    is_dir: bool,
    oid: odb::Oid20,
}

/// Tree order: directories compare as if their name ended in `/`.
fn tree_entry_cmp(a: &RawTreeEntry<'_>, b: &RawTreeEntry<'_>) -> std::cmp::Ordering {
    let key = |e: &RawTreeEntry<'_>, i: usize| {
        e.name.get(i).copied().or_else(|| (e.is_dir && i == e.name.len()).then_some(b'/'))
    };
    let common = a.name.len().min(b.name.len());
    a.name[..common].cmp(&b.name[..common]).then_with(|| key(a, common).cmp(&key(b, common)))
}

/// Parses a tree, or `None` if it is malformed or its entries are not strictly ascending.
fn parse_sorted_tree(buf: &[u8]) -> Option<Vec<RawTreeEntry<'_>>> {
    let (mut out, mut rest) = (Vec::<RawTreeEntry<'_>>::new(), buf);
    while !rest.is_empty() {
        let sp = rest.iter().take(8).position(|&b| b == b' ').filter(|&p| p > 0)?;
        let mode = rest[..sp].iter().try_fold(0u32, |m, &d| {
            (b'0'..=b'7').contains(&d).then(|| (m << 3) | u32::from(d - b'0'))
        })?;
        let after = &rest[sp + 1..];
        let nul = after.iter().position(|&b| b == 0).filter(|&p| p > 0)?;
        let oid = after.get(nul + 1..nul + 21)?.try_into().ok()?;
        let e = RawTreeEntry { name: &after[..nul], is_dir: odb::is_tree_mode(mode), oid };
        if out.last().is_some_and(|prev| tree_entry_cmp(prev, &e).is_ge()) {
            return None;
        }
        out.push(e);
        rest = &after[nul + 21..];
    }
    Some(out)
}

/// Confirms every tree a diff of `a` against `b` has to open is well-formed and sorted. On a
/// mis-sorted tree stock `git`'s merge walk reports different changes than a tolerant one.
fn differing_trees_are_sorted(
    odb: &odb::GitOdb,
    a: Option<&odb::Oid20>,
    b: Option<&odb::Oid20>,
    exact_paths: Option<&[(Vec<u8>, bool)]>,
    prefix: &mut Vec<u8>,
    depth: usize,
) -> Option<()> {
    if a == b {
        return Some(());
    }
    (depth < 128).then_some(())?;
    let load = |t: Option<&odb::Oid20>| match t {
        Some(o) if *o != odb::EMPTY_TREE_OID => odb.read_tree(o).map(Some),
        _ => Some(None),
    };
    let (buf_a, buf_b) = (load(a)?, load(b)?);
    let ea = parse_sorted_tree(buf_a.as_ref().map_or(&[], |v| v.as_slice()))?;
    let eb = parse_sorted_tree(buf_b.as_ref().map_or(&[], |v| v.as_slice()))?;
    let mut descend = |name: &[u8], x: Option<&odb::Oid20>, y: Option<&odb::Oid20>| {
        let plen = prefix.len();
        prefix.extend_from_slice(name);
        prefix.push(b'/');
        let relevant = exact_paths.is_none_or(|eps| {
            eps.iter().any(|(ep, _)| ep.starts_with(prefix) || prefix.starts_with(ep))
        });
        let res = if relevant {
            differing_trees_are_sorted(odb, x, y, exact_paths, prefix, depth + 1)
        } else {
            Some(())
        };
        prefix.truncate(plen);
        res
    };
    let twin = |list: &[RawTreeEntry<'_>], e: &RawTreeEntry<'_>| {
        list.binary_search_by(|p| tree_entry_cmp(p, e)).ok().map(|i| list[i].oid)
    };
    for e in ea.iter().filter(|e| e.is_dir) {
        descend(e.name, Some(&e.oid), twin(&eb, e).as_ref())?;
    }
    for e in eb.iter().filter(|e| e.is_dir) {
        if twin(&ea, e).is_none() {
            descend(e.name, None, Some(&e.oid))?;
        }
    }
    Some(())
}

fn render_tree_diff_names(
    odb: &odb::GitOdb,
    repo: &index::RepoContext,
    t1: Option<&odb::Oid20>,
    t2: Option<&odb::Oid20>,
    exact_paths: Option<&[(Vec<u8>, bool)]>,
    (name_status, nul_term, ignore_renames): (bool, bool, bool),
) -> Option<Vec<u8>> {
    if t1 == t2 {
        return Some(Vec::new());
    }
    let mut changes = Vec::new();
    (odb.diff_trees_with_paths_filtered(t1, t2, 8192, exact_paths, &mut changes)
        == odb::TreeDiffOutcome::Ok)
        .then_some(())?;
    differing_trees_are_sorted(odb, t1, t2, exact_paths, &mut Vec::new(), 0)?;
    if let Some(eps) = exact_paths {
        let is_gl = |ch: &odb::FileChange| match *ch {
            odb::FileChange::Added { mode, .. } | odb::FileChange::Deleted { mode, .. } => {
                odb::is_gitlink_mode(mode)
            }
            odb::FileChange::Modified { old_mode, new_mode, .. } => {
                odb::is_gitlink_mode(old_mode) || odb::is_gitlink_mode(new_mode)
            }
        };
        changes.retain(|pc| {
            eps.iter().any(|(ep, is_dir)| {
                (pc.path.starts_with(ep) && pc.path.get(ep.len()) == Some(&b'/'))
                    || (pc.path == *ep && (!*is_dir || is_gl(&pc.change)))
            })
        });
    }
    if changes.is_empty() {
        return Some(Vec::new());
    }

    let (mut adds, mut dels) = (0usize, 0usize);
    for pc in &changes {
        if !nul_term
            && pc.path.iter().any(|&c| !(0x20..=0x7e).contains(&c) || c == b'"' || c == b'\\')
        {
            return None;
        }
        match pc.change {
            odb::FileChange::Added { mode, .. } if !odb::is_gitlink_mode(mode) => adds += 1,
            odb::FileChange::Deleted { mode, .. } if !odb::is_gitlink_mode(mode) => dels += 1,
            odb::FileChange::Modified { old_mode, new_mode, .. }
                if !odb::is_gitlink_mode(old_mode)
                    && !odb::is_gitlink_mode(new_mode)
                    && (old_mode & 0o170000) == (new_mode & 0o170000) => {}
            _ => return None,
        }
    }

    let attrs_warn = adds > 0 && repo.has_warn_worktree_gitattributes();
    let copy_limit_may_warn = repo.cfg.renames_copies && adds > 0 && {
        // 400 is the Git `< 2.34` default (newer: 1000): defer whenever any Git could warn.
        let lim = repo.cfg.rename_limit.and_then(Result::ok).unwrap_or(400);
        lim <= 0 || adds.saturating_mul(changes.len()) > (lim as usize).saturating_mul(lim as usize)
    };
    let rename_may_change = (adds > 0 && dels > 0)
        || attrs_warn
        || if !name_status { copy_limit_may_warn } else { repo.cfg.renames_copies && adds > 0 };
    if !ignore_renames && rename_may_change {
        return None;
    }

    changes.sort_by(|a, b| a.path.cmp(&b.path));
    let term = if nul_term { b'\0' } else { b'\n' };
    let mut out = Vec::with_capacity(changes.len() * 32);
    for pc in &changes {
        if name_status {
            out.push(match pc.change {
                odb::FileChange::Added { .. } => b'A',
                odb::FileChange::Deleted { .. } => b'D',
                odb::FileChange::Modified { .. } => b'M',
            });
            out.push(if nul_term { b'\0' } else { b'\t' });
        }
        out.extend_from_slice(&pc.path);
        out.push(term);
    }
    Some(out)
}

/// `git diff-tree` loads the index before anything else and dies when it is unusable.
fn index_header_is_sane(repo: &index::RepoContext) -> bool {
    use std::io::Read as _;
    if env::var_os("GIT_INDEX_FILE").is_some() {
        return false;
    }
    let f = match crate::sys::open_nonblocking_ro(&repo.git_dir.join("index")) {
        Ok(f) => f,
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    };
    let mut hdr = Vec::with_capacity(12);
    f.metadata().is_ok_and(|m| m.is_file() && m.len() >= 32)
        && f.take(12).read_to_end(&mut hdr).is_ok()
        && hdr.starts_with(b"DIRC")
        && matches!(hdr.get(4..8), Some([0, 0, 0, 2..=4]))
}

pub(super) fn try_accel_diff_tree_names(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || explicit_paginate_on_tty(&sp.global_args)
        || env::var_os("GIT_EXTERNAL_DIFF").is_some()
        || env::var_os("GIT_PAGER_IN_USE").is_some()
    {
        return None;
    }
    let (pre_dd, post_dd, dd_pos) = split_at_dashdash(sp.rest);
    let (mut no_cid, mut saw_r, mut saw_root, mut no, mut ns, mut nul, mut rev) =
        (false, false, false, false, false, false, None::<&OsString>);
    for arg in pre_dd {
        let b = arg.as_encoded_bytes();
        if !b.starts_with(b"-") {
            if b.is_empty()
                || b.starts_with(b":")
                || b.windows(2)
                    .any(|w| w == b".." || w == b"^!" || w == b"^-" || w == b"@{" || w == b"^{")
                || rev.replace(arg).is_some()
            {
                return None;
            }
            continue;
        }
        match b {
            b"--no-commit-id" => no_cid = true,
            b"--root" => saw_root = true,
            b"--name-only" => no = true,
            b"--name-status" => ns = true,
            b"--no-renames" | b"--no-ext-diff" | b"--no-textconv" | b"--no-color" => {}
            b"-r" => saw_r = true,
            b"-z" => nul = true,
            _ => return None,
        }
    }
    let rev_os = rev.filter(|_| no_cid && saw_r && (no != ns))?;
    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.color_always()
        || repo.cfg.submodule_recurse
        || repo.has_ambiguous_head_ref()
        || (dd_pos.is_none() && rev_may_name_a_file(&repo.work_base, rev_os))
        || !index_header_is_sane(&repo)
    {
        return None;
    }
    let exact_paths = if post_dd.is_empty() {
        None
    } else {
        if repo.cfg.effective_precompose_unicode()
            && post_dd.iter().any(|p| !p.as_encoded_bytes().is_ascii())
        {
            return None;
        }
        Some(
            index::PathSet::compile_raw(&sp.global_args, post_dd, &repo)?
                .exact_repo_paths()?
                .to_vec(),
        )
    };
    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let oid =
        repo.resolve_rev_to_oid(&odb, std::str::from_utf8(rev_os.as_encoded_bytes()).ok()?)?;
    let (meta, parent_tree) = odb.read_commit_full(&oid)?;
    if meta.p1.is_some() || meta.extra_parents {
        return None;
    }
    if parent_tree.is_none() && !saw_root {
        return finish_with_odb(odb, emit_accel_raw_or_fallback(b""));
    }
    let out = render_tree_diff_names(
        &odb,
        &repo,
        parent_tree.as_ref(),
        Some(&meta.tree),
        exact_paths.as_deref(),
        (ns, nul, true),
    )?;
    finish_with_odb(odb, emit_accel_raw_or_fallback(&out))
}

/// Pure-Rust in-process `git diff` fast paths:
/// 1. `[--no-renames] (--name-only | --name-status) [-z] <A> <B>|<A>..<B>|<A>...<B> [-- <paths...>]`
/// 2. O(1) clean-index `git diff (--cached|--staged) [safe flags] [<rev>] [-- <paths...>]`
/// 3. O(1) identical-tree `git diff [safe flags] <revA> <revB> [-- <paths...>]`
/// 4. Clean-worktree `git diff [safe flags] [HEAD] [-- <paths...>]` from `.git/index` stat data
pub(super) fn try_accel_diff_names(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    try_accel_diff_names_inner(git_bin, sp).or_else(|| try_accel_empty_diff(git_bin, sp))
}

fn is_valid_pct_arg(s: &[u8]) -> bool {
    if s.is_empty() {
        return true;
    }
    let d = s.strip_suffix(b"%").unwrap_or(s);
    !d.is_empty()
        && d.len() <= 3
        && d.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(d).ok().and_then(|v| v.parse::<u32>().ok()).is_some_and(|n| n <= 100)
}

fn is_safe_empty_diff_flag(b: &[u8]) -> bool {
    const EXACT: &str = "-p -u --patch --stat --numstat --shortstat --summary \
        --name-only --name-status -z --raw --binary --full-index --abbrev --no-abbrev \
        --color --no-color --no-renames -M -C --find-renames --find-copies \
        --quiet --exit-code --no-ext-diff --no-textconv --no-prefix";
    if flag_in(b, EXACT) {
        return true;
    }
    if let Some(d) = b.strip_prefix(b"-U").or_else(|| b.strip_prefix(b"--unified=")) {
        return !d.is_empty() && d.len() <= 9 && d.iter().all(u8::is_ascii_digit);
    }
    if let Some(s) = b.strip_prefix(b"--stat=") {
        let mut parts = 0usize;
        for part in s.split(|&c| c == b',') {
            parts += 1;
            if parts > 3
                || part.is_empty()
                || part.len() > 9
                || !part.iter().all(u8::is_ascii_digit)
            {
                return false;
            }
        }
        return parts >= 1;
    }
    if let Some(d) = b
        .strip_prefix(b"--stat-width=")
        .or_else(|| b.strip_prefix(b"--stat-name-width="))
        .or_else(|| b.strip_prefix(b"--stat-count="))
        .or_else(|| b.strip_prefix(b"--stat-graph-width="))
    {
        return !d.is_empty() && d.len() <= 9 && d.iter().all(u8::is_ascii_digit);
    }
    if let Some(d) = b.strip_prefix(b"--abbrev=") {
        return !d.is_empty()
            && d.len() <= 2
            && d.iter().all(u8::is_ascii_digit)
            && std::str::from_utf8(d)
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .is_some_and(|n| n <= 40);
    }
    if let Some(c) = b.strip_prefix(b"--color=") {
        return matches!(c, b"always" | b"never" | b"auto");
    }
    if let Some(p) = b
        .strip_prefix(b"-M")
        .or_else(|| b.strip_prefix(b"-C"))
        .or_else(|| b.strip_prefix(b"--find-renames="))
        .or_else(|| b.strip_prefix(b"--find-copies="))
    {
        return is_valid_pct_arg(p);
    }
    if let Some(f) = b.strip_prefix(b"--diff-filter=") {
        return !f.is_empty() && f.iter().all(|c| b"ACDMRTUXB*acdmrtuxb".contains(c));
    }
    if let Some(pfx) = b.strip_prefix(b"--src-prefix=").or_else(|| b.strip_prefix(b"--dst-prefix="))
    {
        return !pfx.contains(&0);
    }
    false
}

fn all_safe_literal_rel_paths(
    global_args: &[OsString],
    post_dd: &[OsString],
    repo: &index::RepoContext,
) -> bool {
    if post_dd.is_empty() {
        return true;
    }
    if repo.cfg.effective_precompose_unicode()
        && post_dd.iter().any(|p| !p.as_encoded_bytes().is_ascii())
    {
        return false;
    }
    post_dd.iter().all(|p| {
        p.as_encoded_bytes() == b"."
            || index::PathSet::compile_raw(global_args, std::slice::from_ref(p), repo)
                .and_then(|ps| ps.exact_repo_paths())
                .is_some()
    })
}

fn try_accel_empty_diff(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    // Larger indexes cost more to `lstat` than a dirty tree's inevitable `git diff` spawn saves.
    const MAX_STAT_ENTRIES: usize = 2_048;
    if sp.saw_nonbenign_dash_c
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
        || explicit_paginate_on_tty(&sp.global_args)
        || env::var_os("GIT_EXTERNAL_DIFF").is_some()
        || env::var_os("GIT_PAGER_IN_USE").is_some()
    {
        return None;
    }
    let (pre_dd, post_dd, dd_pos) = split_at_dashdash(sp.rest);
    let (mut is_cached, mut exclusive_name_modes, mut revs) =
        (false, 0u32, Vec::<&OsString>::with_capacity(2));
    for arg in pre_dd {
        let b = arg.as_encoded_bytes();
        if !b.starts_with(b"-") {
            if b.is_empty()
                || b.starts_with(b":")
                || b.windows(2).any(|w| w == b"^!" || w == b"^-" || w == b"@{" || w == b"^{")
                || revs.len() >= 2
            {
                return None;
            }
            revs.push(arg);
            continue;
        }
        if matches!(b, b"--cached" | b"--staged") {
            is_cached = true;
        } else {
            if b == b"--name-only" {
                exclusive_name_modes |= 1;
            } else if b == b"--name-status" {
                exclusive_name_modes |= 2;
            } else if matches!(b, b"--check" | b"-s" | b"--no-patch") {
                return None;
            }
            if exclusive_name_modes.count_ones() > 1 || !is_safe_empty_diff_flag(b) {
                return None;
            }
        }
    }

    if is_cached {
        if revs.len() > 1 || env::var_os("GIT_INDEX_FILE").is_some() {
            return None;
        }
    } else if revs.len() == 1 && !matches!(revs[0].as_encoded_bytes(), b"HEAD" | b"@") {
        return None;
    }

    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.submodule_recurse
        || repo.has_custom_diff_drivers_or_external()
        || repo.has_ambiguous_head_ref()
        || (dd_pos.is_none() && revs.iter().any(|r| rev_may_name_a_file(&repo.work_base, r)))
        || !all_safe_literal_rel_paths(&sp.global_args, post_dd, &repo)
    {
        return None;
    }

    if !is_cached && revs.is_empty() {
        // Two post-`--` paths with zero revisions can enter Git's implicit `--no-index` mode
        // when a symlink directory inside the worktree resolves outside the repository.
        if post_dd.len() == 2 {
            return None;
        }
        return repo
            .dircache_worktree_matches_index(git_bin, MAX_STAT_ENTRIES)
            .then(|| emit_accel_raw_or_fallback(b""))?;
    }
    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    if is_cached || revs.len() == 1 {
        let rev_oid = match revs.first() {
            None => repo.head_oid.filter(|&h| h != odb::ZERO_OID)?,
            Some(r) => {
                let s = std::str::from_utf8(r.as_encoded_bytes()).ok()?;
                if s.contains("..") {
                    return None;
                }
                repo.resolve_rev_to_oid(&odb, s)?
            }
        };
        let rev_tree = odb.peel_to_tree_oid(&rev_oid)?;
        let clean = if is_cached {
            index::RepoContext::dircache_matches_clean_tree(&repo.git_dir, &rev_tree)
        } else {
            repo.dircache_and_worktree_match_clean_tree(git_bin, &rev_tree, MAX_STAT_ENTRIES)
        };
        if !clean {
            return None;
        }
        return finish_with_odb(odb, emit_accel_raw_or_fallback(b""));
    }

    let (sa, sb) = (
        std::str::from_utf8(revs[0].as_encoded_bytes()).ok()?,
        std::str::from_utf8(revs[1].as_encoded_bytes()).ok()?,
    );
    if sa.contains("..") || sb.contains("..") {
        return None;
    }
    let (oid_a, oid_b) = (repo.resolve_rev_to_oid(&odb, sa)?, repo.resolve_rev_to_oid(&odb, sb)?);
    let (t1, t2) = (odb.peel_to_tree_oid(&oid_a)?, odb.peel_to_tree_oid(&oid_b)?);
    if t1 != t2 {
        return None;
    }
    finish_with_odb(odb, emit_accel_raw_or_fallback(b""))
}

fn try_accel_diff_names_inner(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
        || explicit_paginate_on_tty(&sp.global_args)
        || env::var_os("GIT_EXTERNAL_DIFF").is_some()
        || env::var_os("GIT_PAGER_IN_USE").is_some()
    {
        return None;
    }
    let (pre_dd, post_dd, dd_pos) = split_at_dashdash(sp.rest);
    let (mut name_only, mut name_status, mut nul_term, mut cli_no_renames, mut revs) =
        (false, false, false, false, Vec::with_capacity(2));
    for arg in pre_dd {
        let b = arg.as_encoded_bytes();
        if !b.starts_with(b"-") {
            if b.is_empty()
                || b.starts_with(b":")
                || b.windows(2).any(|w| w == b"^!" || w == b"^-" || w == b"@{" || w == b"^{")
                || revs.len() >= 2
            {
                return None;
            }
            revs.push(arg);
            continue;
        }
        match b {
            b"--name-only" => name_only = true,
            b"--name-status" => name_status = true,
            b"-z" => nul_term = true,
            b"--no-renames" => cli_no_renames = true,
            b"--no-ext-diff" | b"--no-textconv" | b"--no-color" => {}
            _ => return None,
        }
    }
    if name_only == name_status
        || revs.is_empty()
        || (revs.len() == 1 && !revs[0].as_encoded_bytes().windows(2).any(|w| w == b".."))
    {
        return None;
    }

    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.color_always()
        || repo.cfg.submodule_recurse
        || repo.has_ambiguous_head_ref()
        || (dd_pos.is_none() && revs.iter().any(|r| rev_may_name_a_file(&repo.work_base, r)))
    {
        return None;
    }
    let exact_paths = if post_dd.is_empty() {
        None
    } else {
        if repo.cfg.effective_precompose_unicode()
            && post_dd.iter().any(|p| !p.as_encoded_bytes().is_ascii())
        {
            return None;
        }
        Some(
            index::PathSet::compile_raw(&sp.global_args, post_dd, &repo)?
                .exact_repo_paths()?
                .to_vec(),
        )
    };

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let (oid_a, oid_b) = if revs.len() == 2 {
        let (sa, sb) = (
            std::str::from_utf8(revs[0].as_encoded_bytes()).ok()?,
            std::str::from_utf8(revs[1].as_encoded_bytes()).ok()?,
        );
        (!sa.contains("..") && !sb.contains("..")).then_some(())?;
        (repo.resolve_rev_to_oid(&odb, sa)?, repo.resolve_rev_to_oid(&odb, sb)?)
    } else {
        let (ls, rs, is_sym) =
            split_valid_dot_range(std::str::from_utf8(revs[0].as_encoded_bytes()).ok()?)?;
        if is_sym {
            let m = open_index_or_autowarm(git_bin, &repo)?;
            let (ca, cb) = (m.resolve_rev_cid(&repo, ls)?, m.resolve_rev_cid(&repo, rs)?);
            let bases = m.merge_bases(ca, cb, false)?;
            (bases.len() == 1).then_some(())?;
            let oid_b = m.checked_oid_at(cb)?;
            (!m.has_corrupt_block()).then_some((bases[0], oid_b))?
        } else {
            (repo.resolve_rev_to_oid(&odb, ls)?, repo.resolve_rev_to_oid(&odb, rs)?)
        }
    };

    let (t1, t2) = (odb.peel_to_tree_oid(&oid_a)?, odb.peel_to_tree_oid(&oid_b)?);
    let out = render_tree_diff_names(
        &odb,
        &repo,
        Some(&t1),
        Some(&t2),
        exact_paths.as_deref(),
        (name_status, nul_term, cli_no_renames),
    )?;
    finish_with_odb(odb, emit_accel_raw_or_fallback(&out))
}
