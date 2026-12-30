//! Zero-spawn in-process Git ODB & ref plumbing accelerators (`rev-parse`, `symbolic-ref`,
//! `branch --show-current`, `show-ref`, `show`, `cat-file`, `ls-tree`, `log -1`, and `diff --name-*`).

use std::{env, ffi::OsString, fs, io::IsTerminal, path::Path};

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

fn try_accel_rev_parse_pure_wt(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    let repo = sp.resolve_trusted_worktree_repo(git_bin)?;
    if pager_cfg_blocks(&repo, &sp.global_args) {
        return None;
    }
    let (in_git, precomp) = (
        repo.work_base == repo.git_dir || repo.work_base.starts_with(&repo.git_dir),
        repo.cfg.effective_precompose_unicode(),
    );
    let exact_cwd = sp.cwd_ov.is_empty()
        && env::current_dir().ok().is_some_and(|c| {
            c == repo.work_base && fs::canonicalize(&c).ok().as_ref() == Some(&repo.work_base)
        });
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

    let mut out = Vec::with_capacity(sp.rest.len() * 32);
    for arg in sp.rest {
        match arg.as_encoded_bytes() {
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
                push_bool(&mut out, repo.common_git_dir.join("shallow").is_file())
            }
            b"--show-toplevel" if !in_git && !cfg!(windows) => {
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
            b"--absolute-git-dir" if !cfg!(windows) && exact_cwd => {
                push_checked_os_line(&mut out, &repo.git_dir, precomp)?
            }
            b"--git-dir" if !cfg!(windows) && exact_cwd && !in_git => {
                let wt = repo.worktree_root.as_ref()?;
                (!precomp || repo.git_dir.as_os_str().as_encoded_bytes().is_ascii())
                    .then_some(())?;
                if repo.work_base == *wt && dot_git_matches(wt) {
                    out.extend_from_slice(b".git\n");
                } else {
                    push_checked_os_line(&mut out, &repo.git_dir, precomp)?;
                }
            }
            b"--git-common-dir" if !cfg!(windows) && exact_cwd && !in_git => {
                let wt = repo.worktree_root.as_ref()?;
                (!precomp || repo.common_git_dir.as_os_str().as_encoded_bytes().is_ascii())
                    .then_some(())?;
                if repo.common_git_dir == repo.git_dir && dot_git_matches(wt) {
                    push_cdup(&mut out, wt)?;
                    out.extend_from_slice(b".git\n");
                } else {
                    push_checked_os_line(&mut out, &repo.common_git_dir, precomp)?;
                }
            }
            _ => return None,
        }
    }
    emit_accel_raw_or_fallback(&out)
}

pub(super) fn try_accel_rev_parse(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    const PURE_WT: &str = "--is-bare-repository --is-inside-work-tree --is-inside-git-dir \
        --is-shallow-repository --show-toplevel --show-prefix --show-cdup \
        --git-dir --git-common-dir --absolute-git-dir";
    if sp.has_env_gd_wt_or_nonbenign_c() || sp.rest.is_empty() {
        return None;
    }
    if sp.rest.len() <= 8 && sp.rest.iter().all(|a| flag_in(a.as_encoded_bytes(), PURE_WT)) {
        return try_accel_rev_parse_pure_wt(git_bin, sp);
    }

    if sp.rest.len() == 2 && matches!(sp.rest[1].as_encoded_bytes(), b"HEAD" | b"@") {
        let mode = sp.rest[0].as_encoded_bytes();
        if matches!(mode, b"--abbrev-ref" | b"--symbolic-full-name") {
            let repo = sp.resolve_trusted_refs_repo(git_bin, false)?;
            if repo.cfg.is_reftable
                || pager_cfg_blocks(&repo, &sp.global_args)
                || repo.has_ambiguous_head_ref()
            {
                return None;
            }
            let _ = repo.head_oid.filter(|&o| o != odb::ZERO_OID)?;
            let s = match repo.read_head_symref_target().ok()? {
                Some(full) if mode == b"--abbrev-ref" => {
                    repo.unambiguous_short_head_branch(&full)?
                }
                Some(full) => full,
                None => "HEAD".to_string(),
            };
            return emit_line_bytes(s.as_bytes());
        }
    }

    let (mut saw_verify, mut has_quiet, mut short_len, mut rev_os) = (false, false, None, None);
    for a in sp.rest {
        let b = a.as_encoded_bytes();
        if rev_os.is_some() {
            return None;
        }
        if b == b"--verify" {
            saw_verify = true;
        } else if matches!(b, b"-q" | b"--quiet") {
            has_quiet = true;
        } else if let Some(n_raw) = b.strip_prefix(b"--short=") {
            short_len = Some(
                std::str::from_utf8(n_raw)
                    .ok()?
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (4..=40).contains(n))?,
            );
        } else if !b.starts_with(b"-") {
            rev_os = Some(a);
        } else {
            return None;
        }
    }
    let rev_arg = rev_os?;
    if (sp.rest.len() > 1 && !saw_verify && short_len.is_none()) || (has_quiet && !saw_verify) {
        return None;
    }
    let rev_str = std::str::from_utf8(rev_arg.as_encoded_bytes()).ok()?;
    if rev_str.is_empty()
        || rev_str.contains(':')
        || rev_str.contains("..")
        || rev_str.starts_with('^')
        || rev_str.contains("@{")
    {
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
    if matches!(rev_str, "HEAD" | "@") && short_len.is_none() && !repo.cfg.is_reftable {
        return emit_oid_line(&repo.head_oid.filter(|&o| o != odb::ZERO_OID)?);
    }
    if index::history_overridden_loose(&repo.common_git_dir) {
        return None;
    }
    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let oid = repo.resolve_rev_to_oid(&odb, rev_str)?;
    odb.object_exists_fast(&oid).then_some(())?;
    let res = match short_len {
        Some(min_n) => {
            let hex = odb::format_hex_oid(&oid);
            let chosen = (min_n..40).find(|&len| matches!(odb.lookup_unique_prefix_oid(&hex[..len]), Ok(Some(f)) if f == oid)).unwrap_or(40);
            emit_line_bytes(&hex[..chosen])
        }
        None => emit_oid_line(&oid),
    };
    finish_with_odb(odb, res)
}

pub(super) fn try_accel_commit_show_or_log1(
    git_bin: &Path,
    sp: &ReadonlySplit<'_>,
    is_log: bool,
) -> Option<i32> {
    const OTHER_DIFF_EN: &str = "-p -u --patch --stat --numstat --raw --shortstat --summary";
    const BENIGN: &str = "--no-color --color=never --color=auto --no-decorate --no-notes \
        --no-abbrev-commit --no-ext-diff --no-textconv";
    if sp.saw_nonbenign_dash_c
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
    {
        return None;
    }

    let (mut suppress_diff, mut saw_one, mut had_dashdash) = (is_log, !is_log, false);
    let (
        mut saw_s_flag,
        mut want_no,
        mut want_ns,
        mut other_diff,
        mut cli_no_renames,
        mut saw_root,
    ) = (false, false, false, false, false, false);
    let (mut cli_show_sig, mut cli_mailmap, mut fmt_raw, mut rev_arg) = (None, None, None, None);
    let mut i = 0usize;
    while i < sp.rest.len() {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"--" {
            (i + 1 == sp.rest.len()).then_some(())?;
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
            _ if flag_in(b, BENIGN) => {}
            b"-1" | b"-n1" | b"--max-count=1" if is_log => saw_one = true,
            b"-n" | b"--max-count" if is_log => {
                (sp.rest.get(i + 1)?.as_encoded_bytes() == b"1").then_some(())?;
                saw_one = true;
                i += 2;
                continue;
            }
            _ if b.starts_with(b"--format=") || b.starts_with(b"--pretty=") => {
                fmt_raw = b.strip_prefix(b"--format=").or_else(|| b.strip_prefix(b"--pretty="));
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
        || !saw_one
        || (want_names_diff
            && (explicit_paginate_on_tty(&sp.global_args)
                || env::var_os("GIT_EXTERNAL_DIFF").is_some()
                || env::var_os("GIT_PAGER_IN_USE").is_some()))
    {
        return None;
    }
    let raw_spec = fmt_raw?;
    let (pattern, use_term) = if let Some(p) = raw_spec.strip_prefix(b"format:") {
        (p, false)
    } else if let Some(p) = raw_spec.strip_prefix(b"tformat:") {
        (p, true)
    } else if raw_spec.is_empty() || raw_spec.contains(&b'%') {
        (raw_spec, true)
    } else {
        return None;
    };

    let repo = sp.resolve_trusted_repo(git_bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.custom_log_encoding
        || repo.cfg.has_unsafe_pretty
        || cli_show_sig.unwrap_or(repo.cfg.log_show_signature)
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

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let read_commit = |oid: odb::Oid20| -> Option<(odb::Oid20, std::sync::Arc<Vec<u8>>)> {
        let (k, b) = odb.read_object(&oid)?;
        (k == odb::ObjKind::Commit).then_some((oid, b))
    };
    let (commit_oid, raw_bytes) = match rev_arg {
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

    let allow_parents = !repo.common_git_dir.join("shallow").exists();
    let allow_ident = !cli_mailmap.unwrap_or(!repo.cfg.log_mailmap_off)
        || (!repo.cfg.has_mailmap_cfg
            && !repo.cfg.is_bare
            && !repo.cfg.has_custom_worktree
            && repo.worktree_root.as_ref().is_some_and(|wt| {
                matches!(wt.join(".mailmap").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            }));
    let mut rendered = odb::format_raw_commit_pretty(
        &commit_oid,
        &raw_bytes,
        pattern,
        use_term,
        allow_parents,
        allow_ident,
    )?;
    if want_names_diff {
        if repo.cfg.color_always() || repo.cfg.submodule_recurse {
            return None;
        }
        let (meta, parent_tree) = odb.read_commit_full(&commit_oid)?;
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
                if !pattern.is_empty() {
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
        flag_in(mode, "-e -t -s -p blob tree commit tag").then_some((mode, &sp.rest[1]))?
    } else {
        (sp.rest.len() == 1 && !default_paginate_on_tty(&sp.global_args))
            .then_some((b"show".as_slice(), &sp.rest[0]))?
    };

    let spec_b = spec_os.as_encoded_bytes();
    if spec_b.is_empty()
        || spec_b.starts_with(b"-")
        || spec_b.starts_with(b":")
        || (!is_cat_file && !spec_b.contains(&b':'))
    {
        return None;
    }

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
    if repo.cfg.index_off
        || pager_cfg_blocks(&repo, &sp.global_args)
        || repo.has_ambiguous_head_ref()
        || (!is_cat_file
            && (repo.cfg.has_unsafe_pretty || rev_may_name_a_file(&repo.work_base, spec_os)))
    {
        return None;
    }

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let target_oid = if let Some(colon) = spec_b.iter().position(|&b| b == b':') {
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

    let copy_limit_may_warn = repo.cfg.renames_copies && adds > 0 && {
        // 400 is the Git `< 2.34` default (newer: 1000): defer whenever any Git could warn.
        let lim = repo.cfg.rename_limit.and_then(Result::ok).unwrap_or(400);
        lim <= 0 || adds.saturating_mul(changes.len()) > (lim as usize).saturating_mul(lim as usize)
    };
    let rename_may_change = (adds > 0 && dels > 0)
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

/// Pure-Rust in-process `git diff [--no-renames] (--name-only | --name-status) [-z] <A> <B>|<A>..<B>|<A>...<B> [-- <paths...>]`.
pub(super) fn try_accel_diff_names(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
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
    if name_only == name_status || revs.is_empty() {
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
