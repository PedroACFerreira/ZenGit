//! Zero-spawn in-process Git ODB & ref plumbing accelerators (`rev-parse`, `symbolic-ref`,
//! `branch --show-current`, `show`, `cat-file`, `ls-tree`, and `log -1 --format=...`).

use std::{env, ffi::OsString, fs, io::IsTerminal, path::Path};

use crate::{
    cli,
    index::{self, RepoContext},
    odb, stats,
    tools::{self, report_executed_route},
};

use super::{
    ReadonlySplit, default_paginate_on_tty, emit_accel_raw_or_fallback, emit_oid_line,
    explicit_paginate_on_tty, global_args_safe_for_odb_fast, rev_may_name_a_file,
};

pub(super) fn try_accel_branch_show_current(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || sp.gd_ov.is_some()
        || env::var_os("GIT_DIR").is_some()
        || env::var_os("GIT_WORK_TREE").is_some()
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || sp.rest.len() != 1
        || sp.rest[0].as_encoded_bytes() != b"--show-current"
        || explicit_paginate_on_tty(&sp.global_args)
    {
        return None;
    }
    let repo = RepoContext::resolve_worktree_only(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        None,
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.is_reftable
        || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
    {
        return None;
    }
    match repo.read_head_symref_target().ok()? {
        Some(full) => {
            let branch = full.strip_prefix("refs/heads/")?;
            let mut out = Vec::with_capacity(branch.len() + 1);
            out.extend_from_slice(branch.as_bytes());
            out.push(b'\n');
            emit_accel_raw_or_fallback(&out)
        }
        None => emit_accel_raw_or_fallback(b""),
    }
}

pub(super) fn try_accel_symbolic_ref(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || sp.gd_ov.is_some()
        || env::var_os("GIT_DIR").is_some()
        || env::var_os("GIT_WORK_TREE").is_some()
        || explicit_paginate_on_tty(&sp.global_args)
    {
        return None;
    }
    let mut quiet = false;
    let mut want_short = false;
    let mut target_arg: Option<&[u8]> = None;
    for a in sp.rest {
        match a.as_encoded_bytes() {
            b"-q" | b"--quiet" => quiet = true,
            b"--short" => want_short = true,
            b if !b.starts_with(b"-") && target_arg.is_none() => target_arg = Some(b),
            _ => return None,
        }
    }
    if target_arg != Some(b"HEAD") {
        return None;
    }
    if !want_short && !quiet && global_args_safe_for_odb_fast(&sp.global_args) {
        let repo = RepoContext::resolve_worktree_only(
            git_bin,
            &sp.global_args,
            &sp.cwd_ov,
            None,
            &sp.cli_cfg,
        )?;
        if !repo.is_trusted_same_owner_worktree()
            || repo.cfg.is_reftable
            || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        {
            return None;
        }
        let mut full = repo.read_head_symref_target().ok()??;
        full.push('\n');
        return emit_accel_raw_or_fallback(full.as_bytes());
    }
    let repo = RepoContext::resolve_refs_only(
        git_bin,
        &sp.global_args,
        &sp.cwd_ov,
        sp.gd_ov.as_ref(),
        &sp.cli_cfg,
    )?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.is_reftable
        || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    if let Some(full) = repo.read_head_symref_target().ok()? {
        let mut out = if want_short {
            repo.unambiguous_short_head_branch(&full)?.into_bytes()
        } else {
            full.into_bytes()
        };
        out.push(b'\n');
        emit_accel_raw_or_fallback(&out)
    } else if quiet && repo.head_oid.filter(|&o| o != odb::ZERO_OID).is_some() {
        tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
        report_executed_route("accelerated-log");
        Some(1)
    } else {
        None
    }
}

pub(super) fn try_accel_show_ref(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || sp.gd_ov.is_some()
        || env::var_os("GIT_DIR").is_some()
        || env::var_os("GIT_WORK_TREE").is_some()
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || explicit_paginate_on_tty(&sp.global_args)
    {
        return None;
    }
    let mut saw_verify = false;
    let mut quiet = false;
    let mut hash_only = false;
    let mut target_ref: Option<&str> = None;
    let mut saw_dd = false;
    for a in sp.rest {
        let b = a.as_encoded_bytes();
        if !saw_dd {
            if b == b"--" {
                saw_dd = true;
                continue;
            }
            if b == b"--verify" {
                saw_verify = true;
                continue;
            }
            if matches!(b, b"-q" | b"--quiet") {
                quiet = true;
                continue;
            }
            if matches!(b, b"-s" | b"--hash") {
                hash_only = true;
                continue;
            }
            if b.starts_with(b"-") {
                return None;
            }
        }
        if target_ref.is_some() {
            return None;
        }
        target_ref = Some(std::str::from_utf8(b).ok()?);
    }
    let ref_name = target_ref.filter(|r| {
        saw_verify
            && (*r == "HEAD" || r.starts_with("refs/"))
            && index::refs_is_valid_git_ref_name(r)
    })?;
    let repo =
        RepoContext::resolve_refs_only(git_bin, &sp.global_args, &sp.cwd_ov, None, &sp.cli_cfg)?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.is_reftable
        || repo.cfg.index_off
        || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    match repo.resolve_exact_ref_unpeeled(ref_name) {
        Ok(Some(oid)) if oid != odb::ZERO_OID => {
            let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
            odb.read_object_header_info(&oid)?;
            if quiet {
                tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
                report_executed_route("accelerated-log");
                return Some(0);
            }
            let hex = odb::format_hex_oid(&oid);
            if hash_only {
                let mut out = [0u8; 41];
                out[..40].copy_from_slice(&hex);
                out[40] = b'\n';
                emit_accel_raw_or_fallback(&out)
            } else {
                let mut out = Vec::with_capacity(42 + ref_name.len());
                out.extend_from_slice(&hex);
                out.push(b' ');
                out.extend_from_slice(ref_name.as_bytes());
                out.push(b'\n');
                emit_accel_raw_or_fallback(&out)
            }
        }
        Ok(None) if quiet => {
            tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
            report_executed_route("accelerated-log");
            Some(1)
        }
        _ => None,
    }
}

fn is_pure_worktree_rev_parse_flag(b: &[u8]) -> bool {
    matches!(
        b,
        b"--is-bare-repository"
            | b"--is-inside-work-tree"
            | b"--is-inside-git-dir"
            | b"--is-shallow-repository"
            | b"--show-toplevel"
            | b"--show-prefix"
            | b"--show-cdup"
            | b"--git-dir"
            | b"--git-common-dir"
            | b"--absolute-git-dir"
    )
}

pub(super) fn try_accel_rev_parse(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || sp.gd_ov.is_some()
        || env::var_os("GIT_DIR").is_some()
        || env::var_os("GIT_WORK_TREE").is_some()
        || sp.rest.is_empty()
        || explicit_paginate_on_tty(&sp.global_args)
    {
        return None;
    }
    if sp.rest.len() <= 8
        && sp
            .rest
            .iter()
            .all(|a| is_pure_worktree_rev_parse_flag(a.as_encoded_bytes()))
    {
        let repo = RepoContext::resolve_worktree_only(
            git_bin,
            &sp.global_args,
            &sp.cwd_ov,
            None,
            &sp.cli_cfg,
        )?;
        if !repo.is_trusted_same_owner_worktree()
            || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        {
            return None;
        }
        let in_git = repo.work_base == repo.git_dir || repo.work_base.starts_with(&repo.git_dir);
        let cur_dir_opt = env::current_dir().ok();
        let exact_cwd = sp.cwd_ov.is_empty()
            && cur_dir_opt.as_ref().is_some_and(|c| {
                c == &repo.work_base && fs::canonicalize(c).ok().as_ref() == Some(&repo.work_base)
            });
        let mut out = Vec::with_capacity(sp.rest.len() * 32);
        for arg in sp.rest {
            match arg.as_encoded_bytes() {
                b"--is-bare-repository" => {
                    if (repo.cfg.set_mask & cli::CFG_SET_BARE) == 0
                        && (in_git || repo.worktree_root.is_none())
                    {
                        return None;
                    }
                    out.extend_from_slice(b"false\n");
                }
                b"--is-inside-git-dir" => {
                    out.extend_from_slice(if in_git { b"true\n" } else { b"false\n" });
                }
                b"--is-inside-work-tree" => {
                    let in_wt = !in_git && repo.worktree_root.is_some();
                    out.extend_from_slice(if in_wt { b"true\n" } else { b"false\n" });
                }
                b"--is-shallow-repository" => {
                    let is_sh = repo.common_git_dir.join("shallow").is_file();
                    out.extend_from_slice(if is_sh { b"true\n" } else { b"false\n" });
                }
                b"--show-toplevel" => {
                    if in_git || cfg!(windows) {
                        return None;
                    }
                    let wt = repo.worktree_root.as_ref()?;
                    let wtb = wt.as_os_str().as_encoded_bytes();
                    if repo.cfg.effective_precompose_unicode() && !wtb.is_ascii() {
                        return None;
                    }
                    out.extend_from_slice(wtb);
                    out.push(b'\n');
                }
                b"--show-prefix" => {
                    if in_git || cfg!(windows) {
                        return None;
                    }
                    let wt = repo.worktree_root.as_ref()?;
                    let rel = repo.work_base.strip_prefix(wt).ok()?;
                    let rb = rel.as_os_str().as_encoded_bytes();
                    if repo.cfg.effective_precompose_unicode() && !rb.is_ascii() {
                        return None;
                    }
                    if !rb.is_empty() {
                        out.extend_from_slice(rb);
                        if !out.ends_with(b"/") {
                            out.push(b'/');
                        }
                    }
                    out.push(b'\n');
                }
                b"--show-cdup" => {
                    if in_git || cfg!(windows) {
                        return None;
                    }
                    let wt = repo.worktree_root.as_ref()?;
                    let rel = repo.work_base.strip_prefix(wt).ok()?;
                    let depth = rel.components().count();
                    for _ in 0..depth {
                        out.extend_from_slice(b"../");
                    }
                    out.push(b'\n');
                }
                b"--absolute-git-dir" => {
                    if cfg!(windows) || !exact_cwd {
                        return None;
                    }
                    let gdb = repo.git_dir.as_os_str().as_encoded_bytes();
                    if repo.cfg.effective_precompose_unicode() && !gdb.is_ascii() {
                        return None;
                    }
                    out.extend_from_slice(gdb);
                    out.push(b'\n');
                }
                b"--git-dir" => {
                    if cfg!(windows) || !exact_cwd || in_git {
                        return None;
                    }
                    let wt = repo.worktree_root.as_ref()?;
                    let gdb = repo.git_dir.as_os_str().as_encoded_bytes();
                    if repo.cfg.effective_precompose_unicode() && !gdb.is_ascii() {
                        return None;
                    }
                    let dot_git = wt.join(".git");
                    let dot_git_is_git_dir = fs::metadata(&dot_git).is_ok_and(|m| m.is_dir())
                        && (repo.git_dir == dot_git
                            || fs::canonicalize(&dot_git).ok().as_ref() == Some(&repo.git_dir));
                    if repo.work_base == *wt && dot_git_is_git_dir {
                        out.extend_from_slice(b".git\n");
                    } else {
                        out.extend_from_slice(gdb);
                        out.push(b'\n');
                    }
                }
                b"--git-common-dir" => {
                    if cfg!(windows) || !exact_cwd || in_git {
                        return None;
                    }
                    let wt = repo.worktree_root.as_ref()?;
                    let cdb = repo.common_git_dir.as_os_str().as_encoded_bytes();
                    if repo.cfg.effective_precompose_unicode() && !cdb.is_ascii() {
                        return None;
                    }
                    let dot_git = wt.join(".git");
                    let dot_git_is_common_dir = repo.common_git_dir == repo.git_dir
                        && fs::metadata(&dot_git).is_ok_and(|m| m.is_dir())
                        && (repo.git_dir == dot_git
                            || fs::canonicalize(&dot_git).ok().as_ref() == Some(&repo.git_dir));
                    if dot_git_is_common_dir {
                        let rel = repo.work_base.strip_prefix(wt).ok()?;
                        let depth = rel.components().count();
                        for _ in 0..depth {
                            out.extend_from_slice(b"../");
                        }
                        out.extend_from_slice(b".git\n");
                    } else {
                        out.extend_from_slice(cdb);
                        out.push(b'\n');
                    }
                }
                _ => return None,
            }
        }
        return emit_accel_raw_or_fallback(&out);
    }
    if sp.rest.len() == 2 && matches!(sp.rest[1].as_encoded_bytes(), b"HEAD" | b"@") {
        let mode = sp.rest[0].as_encoded_bytes();
        if matches!(mode, b"--abbrev-ref" | b"--symbolic-full-name") {
            let repo = RepoContext::resolve_refs_only(
                git_bin,
                &sp.global_args,
                &sp.cwd_ov,
                None,
                &sp.cli_cfg,
            )?;
            if !repo.is_trusted_same_owner_worktree()
                || repo.cfg.is_reftable
                || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
                || repo.has_ambiguous_head_ref()
            {
                return None;
            }
            let _head_oid = repo.head_oid.filter(|&o| o != odb::ZERO_OID)?;
            let mut out = if let Some(full) = repo.read_head_symref_target().ok()? {
                if mode == b"--abbrev-ref" {
                    repo.unambiguous_short_head_branch(&full)?.into_bytes()
                } else {
                    full.into_bytes()
                }
            } else {
                b"HEAD".to_vec()
            };
            out.push(b'\n');
            return emit_accel_raw_or_fallback(&out);
        }
    }

    let mut saw_verify = false;
    let mut short_len: Option<usize> = None;
    let mut rev_os: Option<&OsString> = None;
    for a in sp.rest {
        let b = a.as_encoded_bytes();
        if b == b"--verify" && rev_os.is_none() {
            saw_verify = true;
        } else if matches!(b, b"-q" | b"--quiet") && rev_os.is_none() {
            // Valid alongside `--verify` before `<rev>` (`git rev-parse HEAD --verify` exits 128).
        } else if let Some(n_raw) = b.strip_prefix(b"--short=")
            && rev_os.is_none()
        {
            let n: usize = std::str::from_utf8(n_raw).ok()?.parse().ok()?;
            if !(4..=40).contains(&n) {
                return None;
            }
            short_len = Some(n);
        } else if !b.starts_with(b"-") && rev_os.is_none() {
            rev_os = Some(a);
        } else {
            return None;
        }
    }
    if rev_os.is_none() || (sp.rest.len() > 1 && !saw_verify && short_len.is_none()) {
        return None;
    }
    let has_quiet = sp
        .rest
        .iter()
        .any(|a| matches!(a.as_encoded_bytes(), b"-q" | b"--quiet"));
    if has_quiet && !saw_verify {
        return None;
    }
    let rev_arg = rev_os?;
    let rev_str = std::str::from_utf8(rev_arg.as_encoded_bytes()).ok()?;
    if rev_str.is_empty()
        || rev_str.contains(':')
        || rev_str.contains("..")
        || rev_str.starts_with('^')
        || rev_str.contains("@{")
    {
        return None;
    }
    let repo =
        RepoContext::resolve_refs_only(git_bin, &sp.global_args, &sp.cwd_ov, None, &sp.cli_cfg)?;
    if !repo.is_trusted_same_owner_worktree()
        || repo.cfg.index_off
        || (repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args))
        || repo.has_ambiguous_head_ref()
        || (!saw_verify && rev_may_name_a_file(&repo.work_base, rev_arg))
    {
        return None;
    }
    if matches!(rev_str, "HEAD" | "@") && short_len.is_none() && !repo.cfg.is_reftable {
        let oid = repo.head_oid.filter(|&o| o != odb::ZERO_OID)?;
        return emit_oid_line(&oid);
    }
    if index::history_overridden_loose(&repo.common_git_dir) {
        return None;
    }
    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let oid = repo.resolve_rev_to_oid(&odb, rev_str)?;
    if !odb.object_exists_fast(&oid) {
        return None;
    }
    let res = if let Some(min_n) = short_len {
        let hex = odb::format_hex_oid(&oid);
        let mut chosen = 40usize;
        for len in min_n..40 {
            match odb.lookup_unique_prefix_oid(&hex[..len]) {
                Ok(Some(found)) if found == oid => {
                    chosen = len;
                    break;
                }
                _ => {}
            }
        }
        let mut out = Vec::with_capacity(chosen + 1);
        out.extend_from_slice(&hex[..chosen]);
        out.push(b'\n');
        emit_accel_raw_or_fallback(&out)
    } else {
        emit_oid_line(&oid)
    };
    if res.is_some() {
        std::mem::forget(odb);
    }
    res
}

pub(super) fn try_accel_commit_show_or_log1(
    git_bin: &Path,
    sp: &ReadonlySplit<'_>,
    is_log: bool,
) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
    {
        return None;
    }

    let mut suppress_diff = is_log;
    let mut saw_one = !is_log;
    let mut cli_show_sig: Option<bool> = None;
    let mut cli_mailmap: Option<bool> = None;
    let mut fmt_raw: Option<&[u8]> = None;
    let mut rev_arg: Option<&OsString> = None;
    let mut had_dashdash = false;
    let mut i = 0usize;
    while i < sp.rest.len() {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"--" {
            if i + 1 != sp.rest.len() {
                return None;
            }
            had_dashdash = true;
            break;
        }
        match b {
            b"-s" | b"--no-patch" => suppress_diff = true,
            b"-p" | b"-u" | b"--patch" | b"--stat" | b"--numstat" | b"--raw" | b"--shortstat"
            | b"--name-only" | b"--name-status" | b"--summary"
                if !is_log =>
            {
                suppress_diff = false
            }
            b"--no-show-signature" => cli_show_sig = Some(false),
            b"--no-mailmap" | b"--no-use-mailmap" => cli_mailmap = Some(false),
            b"--mailmap" | b"--use-mailmap" => cli_mailmap = Some(true),
            b"--no-color"
            | b"--color=never"
            | b"--color=auto"
            | b"--no-decorate"
            | b"--no-notes"
            | b"--no-abbrev-commit"
            | b"--no-ext-diff"
            | b"--no-textconv" => {}
            b"-1" | b"-n1" | b"--max-count=1" if is_log => saw_one = true,
            b"-n" | b"--max-count" if is_log => {
                if sp.rest.get(i + 1)?.as_encoded_bytes() != b"1" {
                    return None;
                }
                saw_one = true;
                i += 2;
                continue;
            }
            _ => {
                if let Some(v) = b
                    .strip_prefix(b"--format=")
                    .or_else(|| b.strip_prefix(b"--pretty="))
                {
                    fmt_raw = Some(v);
                } else if b.starts_with(b"-") {
                    return None;
                } else {
                    if rev_arg.is_some() {
                        return None;
                    }
                    rev_arg = Some(&sp.rest[i]);
                }
            }
        }
        i += 1;
    }
    if !suppress_diff || !saw_one {
        return None;
    }
    let raw_spec = fmt_raw?;
    let (pattern, use_terminator) = if let Some(p) = raw_spec.strip_prefix(b"format:") {
        (p, false)
    } else if let Some(p) = raw_spec.strip_prefix(b"tformat:") {
        (p, true)
    } else if raw_spec.is_empty() || raw_spec.contains(&b'%') {
        (raw_spec, true)
    } else {
        return None;
    };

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
        || repo.cfg.custom_log_encoding
        || repo.cfg.has_unsafe_pretty
        || cli_show_sig.unwrap_or(repo.cfg.log_show_signature)
    {
        return None;
    }
    if !had_dashdash {
        match rev_arg {
            None => {
                if repo.has_ambiguous_head_ref() {
                    return None;
                }
            }
            Some(r) => {
                if (r.as_encoded_bytes() == b"HEAD" && repo.has_ambiguous_head_ref())
                    || rev_may_name_a_file(&repo.work_base, r)
                {
                    return None;
                }
            }
        }
    } else if rev_arg.map(|r| r.as_encoded_bytes()) == Some(b"HEAD")
        && repo.has_ambiguous_head_ref()
    {
        return None;
    }

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let (commit_oid, raw_bytes) = match rev_arg {
        None => {
            let hd = repo.head_oid.filter(|&h| h != odb::ZERO_OID)?;
            let (kind, bytes) = odb.read_object(&hd)?;
            if kind != odb::ObjKind::Commit {
                return None;
            }
            (hd, bytes)
        }
        Some(r) => {
            let rev_str = r.to_str()?;
            let oid0 = repo.resolve_rev_to_oid(&odb, rev_str)?;
            let (kind0, bytes0) = odb.read_object(&oid0)?;
            if kind0 == odb::ObjKind::Commit {
                (oid0, bytes0)
            } else if is_log && kind0 == odb::ObjKind::Tag {
                let peeled = repo.resolve_rev_to_oid(&odb, &format!("{rev_str}^{{commit}}"))?;
                let (kind1, bytes1) = odb.read_object(&peeled)?;
                if kind1 != odb::ObjKind::Commit {
                    return None;
                }
                (peeled, bytes1)
            } else {
                return None;
            }
        }
    };

    let allow_parents = !repo.common_git_dir.join("shallow").exists();
    let use_mailmap = cli_mailmap.unwrap_or(!repo.cfg.log_mailmap_off);
    let allow_ident_names = !use_mailmap
        || (!repo.cfg.has_mailmap_cfg
            && !repo.cfg.is_bare
            && !repo.cfg.has_custom_worktree
            && repo.worktree_root.as_ref().is_some_and(|wt| {
                matches!(
                    wt.join(".mailmap").symlink_metadata(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                )
            }));
    let rendered = odb::format_raw_commit_pretty(
        &commit_oid,
        &raw_bytes,
        pattern,
        use_terminator,
        allow_parents,
        allow_ident_names,
    )?;
    let res = emit_accel_raw_or_fallback(&rendered);
    if res.is_some() {
        std::mem::forget(odb);
    }
    res
}

pub(super) fn try_accel_ls_tree(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.saw_nonbenign_dash_c
        || env::var_os("GIT_WORK_TREE").is_some()
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || default_paginate_on_tty(&sp.global_args)
    {
        return None;
    }

    let mut recurse = false;
    let mut only_trees = false;
    let mut show_t = false;
    let mut name_only = false;
    let mut name_only_flags = 0u8;
    let mut nul_term = false;
    let mut full_tree = false;
    let mut tree_arg: Option<&OsString> = None;
    for (i, arg) in sp.rest.iter().enumerate() {
        let b = arg.as_encoded_bytes();
        if b == b"--" {
            if i + 1 != sp.rest.len() {
                return None;
            }
            break;
        }
        match b {
            b"-r" => recurse = true,
            b"-d" => only_trees = true,
            b"-t" => show_t = true,
            b"-z" => nul_term = true,
            b"--name-only" | b"--name-status" => {
                name_only_flags = name_only_flags.saturating_add(1);
                if name_only_flags > 1 {
                    return None;
                }
                name_only = true;
            }
            b"--full-name" => {}
            b"--full-tree" => full_tree = true,
            _ if b.starts_with(b"-")
                && !b.starts_with(b"--")
                && b.len() > 2
                && b[1..]
                    .iter()
                    .all(|c| matches!(c, b'r' | b'd' | b't' | b'z')) =>
            {
                for &c in &b[1..] {
                    match c {
                        b'r' => recurse = true,
                        b'd' => only_trees = true,
                        b't' => show_t = true,
                        b'z' => nul_term = true,
                        _ => unreachable!(),
                    }
                }
            }
            _ if b.starts_with(b"-") => return None,
            _ => {
                if tree_arg.is_some() {
                    return None;
                }
                tree_arg = Some(arg);
            }
        }
    }
    let spec_str = tree_arg?.to_str()?;
    if spec_str.is_empty() {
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
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    if repo.cfg.has_custom_worktree
        || (!full_tree && !repo.cfg.is_bare && repo.worktree_root.as_ref() != Some(&repo.work_base))
    {
        return None;
    }

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let target_tree = if let Some(colon) = spec_str.find(':') {
        let (rev_part, path_part) = (&spec_str[..colon], &spec_str[colon + 1..]);
        if rev_part.is_empty()
            || path_part.starts_with('/')
            || path_part.contains("//")
            || path_part.split('/').any(|c| c == "." || c == "..")
            || (repo.cfg.effective_precompose_unicode() && !path_part.is_ascii())
        {
            return None;
        }
        let rev_tree_spec = if rev_part.ends_with("^{tree}") {
            rev_part.to_string()
        } else {
            format!("{rev_part}^{{tree}}")
        };
        let root_tree = repo.resolve_rev_to_oid(&odb, &rev_tree_spec)?;
        let trimmed = path_part.trim_end_matches('/');
        if trimmed.is_empty() {
            root_tree
        } else {
            let comps: Vec<&[u8]> = trimmed
                .as_bytes()
                .split(|&b| b == b'/')
                .filter(|s| !s.is_empty())
                .collect();
            let (sub_mode, sub_oid) = odb.lookup_tree_path_entry(&root_tree, &comps, true)??;
            if !odb::is_tree_mode(sub_mode) {
                return None;
            }
            sub_oid
        }
    } else {
        let rev_tree_spec = if spec_str.ends_with("^{tree}") {
            spec_str.to_string()
        } else {
            format!("{spec_str}^{{tree}}")
        };
        repo.resolve_rev_to_oid(&odb, &rev_tree_spec)?
    };

    let rendered = odb.render_ls_tree(
        &target_tree,
        odb::LsTreeOpts {
            recurse,
            only_trees,
            show_trees_on_recurse: show_t,
            name_only,
            nul_term,
            max_entries: 262_144,
        },
    )?;
    let res = emit_accel_raw_or_fallback(&rendered);
    if res.is_some() {
        std::mem::forget(odb);
    }
    res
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
        if !matches!(
            mode,
            b"-e" | b"-t" | b"-s" | b"-p" | b"blob" | b"tree" | b"commit" | b"tag"
        ) {
            return None;
        }
        (mode, &sp.rest[1])
    } else {
        if sp.rest.len() != 1 || default_paginate_on_tty(&sp.global_args) {
            return None;
        }
        (b"show".as_slice(), &sp.rest[0])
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
        let res = emit_accel_raw_or_fallback(&bytes);
        if res.is_some() {
            std::mem::forget(odb);
        }
        return res;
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
        || (!is_cat_file
            && (repo.cfg.has_unsafe_pretty || rev_may_name_a_file(&repo.work_base, spec_os)))
    {
        return None;
    }

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let target_oid = if let Some(colon) = spec_b.iter().position(|&b| b == b':') {
        if colon == 0 {
            return None;
        }
        let rev_str = std::str::from_utf8(&spec_b[..colon]).ok()?;
        let path_b = &spec_b[colon + 1..];
        if (repo.cfg.effective_precompose_unicode() && !path_b.is_ascii())
            || path_b.starts_with(b"/")
        {
            return None;
        }
        let root_tree = repo.resolve_rev_to_tree_oid(&odb, rev_str)?;
        if path_b.is_empty() {
            root_tree
        } else {
            let dir_only = path_b.ends_with(b"/");
            let trimmed = path_b.strip_suffix(b"/").unwrap_or(path_b);
            if trimmed.is_empty() {
                return None;
            }
            let mut comps: Vec<&[u8]> = Vec::new();
            for c in trimmed.split(|&x| x == b'/') {
                if c.is_empty() || c == b"." || c == b".." {
                    return None;
                }
                comps.push(c);
            }
            let (entry_mode, entry_oid) =
                odb.lookup_tree_path_entry(&root_tree, &comps, dir_only)??;
            if odb::is_gitlink_mode(entry_mode) || (dir_only && !odb::is_tree_mode(entry_mode)) {
                return None;
            }
            entry_oid
        }
    } else if is_cat_file {
        let spec_str = std::str::from_utf8(spec_b).ok()?;
        repo.resolve_rev_to_oid(&odb, spec_str)?
    } else {
        return None;
    };

    if is_cat_file && mode_b == b"-e" {
        if !odb.object_exists_fast(&target_oid) {
            return None;
        }
        tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
        report_executed_route("accelerated-log");
        std::mem::forget(odb);
        return Some(0);
    }

    let obj_kind_label = |k: odb::ObjKind| -> &'static [u8] {
        match k {
            odb::ObjKind::Blob => b"blob\n",
            odb::ObjKind::Tree => b"tree\n",
            odb::ObjKind::Commit => b"commit\n",
            odb::ObjKind::Tag => b"tag\n",
        }
    };

    if is_cat_file
        && matches!(mode_b, b"-t" | b"-s")
        && let Some((lkind, lsz)) = odb.read_object_header_info(&target_oid)
    {
        let res = if mode_b == b"-t" {
            emit_accel_raw_or_fallback(obj_kind_label(lkind))
        } else {
            emit_accel_raw_or_fallback(format!("{lsz}\n").as_bytes())
        };
        if res.is_some() {
            std::mem::forget(odb);
        }
        return res;
    }

    let odb::ReadObjOutcome::Data(kind, bytes) =
        odb.read_object_bounded(&target_oid, 64 * 1024 * 1024)
    else {
        return None;
    };

    let res = match mode_b {
        b"show" => match kind {
            odb::ObjKind::Blob => emit_accel_raw_or_fallback(&bytes),
            odb::ObjKind::Tree => {
                if repo.cfg.color_always()
                    || std::io::stdout().is_terminal()
                    || env::var_os("GIT_PAGER_IN_USE").is_some()
                {
                    return None;
                }
                let rendered = odb::GitOdb::render_tree_entries(&bytes, Some(spec_b))?;
                emit_accel_raw_or_fallback(&rendered)
            }
            _ => return None,
        },
        b"-e" => {
            tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
            report_executed_route("accelerated-log");
            Some(0)
        }
        b"-t" => emit_accel_raw_or_fallback(obj_kind_label(kind)),
        b"-s" => emit_accel_raw_or_fallback(format!("{}\n", bytes.len()).as_bytes()),
        b"blob" if kind == odb::ObjKind::Blob => emit_accel_raw_or_fallback(&bytes),
        b"tree" if kind == odb::ObjKind::Tree => emit_accel_raw_or_fallback(&bytes),
        b"commit" if kind == odb::ObjKind::Commit => emit_accel_raw_or_fallback(&bytes),
        b"tag" if kind == odb::ObjKind::Tag => emit_accel_raw_or_fallback(&bytes),
        b"-p" => match kind {
            odb::ObjKind::Blob | odb::ObjKind::Commit | odb::ObjKind::Tag => {
                emit_accel_raw_or_fallback(&bytes)
            }
            odb::ObjKind::Tree => {
                let rendered = odb::GitOdb::render_tree_entries(&bytes, None)?;
                emit_accel_raw_or_fallback(&rendered)
            }
        },
        _ => return None,
    };
    if res.is_some() {
        std::mem::forget(odb);
    }
    res
}

/// Pure-Rust in-process `git diff [--no-renames] (--name-only | --name-status) [-z] <A> <B>|<A>..<B>|<A>...<B> [-- <paths...>]`
/// when rename/copy/typechange output cannot differ from direct two-tree diffing.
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
    let dd_pos = sp.rest.iter().position(|a| a.as_encoded_bytes() == b"--");
    let pre_dd = match dd_pos {
        Some(p) => &sp.rest[..p],
        None => sp.rest,
    };
    let post_dd = match dd_pos {
        Some(p) => &sp.rest[p + 1..],
        None => &[],
    };

    let mut name_only = false;
    let mut name_status = false;
    let mut nul_term = false;
    let mut cli_no_renames = false;
    let mut revs: Vec<&OsString> = Vec::with_capacity(2);
    for arg in pre_dd {
        let b = arg.as_encoded_bytes();
        if !b.starts_with(b"-") {
            if b.is_empty()
                || b.starts_with(b":")
                || b.windows(2)
                    .any(|w| w == b"^!" || w == b"^-" || w == b"@{" || w == b"^{")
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
        || repo.cfg.color_always()
        || repo.cfg.submodule_recurse
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    if dd_pos.is_none() && revs.iter().any(|r| rev_may_name_a_file(&repo.work_base, r)) {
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
        let ps = index::PathSet::compile_raw(&sp.global_args, post_dd, &repo)?;
        Some(ps.exact_repo_paths()?.to_vec())
    };

    let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
    let (oid_a, oid_b) = if revs.len() == 2 {
        let sa = std::str::from_utf8(revs[0].as_encoded_bytes()).ok()?;
        let sb = std::str::from_utf8(revs[1].as_encoded_bytes()).ok()?;
        if sa.contains("..") || sb.contains("..") {
            return None;
        }
        (
            repo.resolve_rev_to_oid(&odb, sa)?,
            repo.resolve_rev_to_oid(&odb, sb)?,
        )
    } else {
        let s = std::str::from_utf8(revs[0].as_encoded_bytes()).ok()?;
        if let Some((lhs, rhs)) = s.split_once("...") {
            if (lhs.is_empty() && rhs.is_empty())
                || lhs.ends_with('.')
                || rhs.starts_with('.')
                || rhs.contains("..")
            {
                return None;
            }
            let ls = if lhs.is_empty() { "HEAD" } else { lhs };
            let rs = if rhs.is_empty() { "HEAD" } else { rhs };
            let mapped = repo.open_any_valid_index(git_bin)?;
            let ca = mapped.resolve_rev_cid(&repo, ls)?;
            let cb = mapped.resolve_rev_cid(&repo, rs)?;
            let bases = mapped.merge_bases(ca, cb, false)?;
            if bases.len() != 1 {
                return None;
            }
            (bases[0], mapped.oid_at(cb))
        } else if let Some((lhs, rhs)) = s.split_once("..") {
            if (lhs.is_empty() && rhs.is_empty())
                || lhs.ends_with('.')
                || rhs.starts_with('.')
                || rhs.contains("..")
            {
                return None;
            }
            let ls = if lhs.is_empty() { "HEAD" } else { lhs };
            let rs = if rhs.is_empty() { "HEAD" } else { rhs };
            (
                repo.resolve_rev_to_oid(&odb, ls)?,
                repo.resolve_rev_to_oid(&odb, rs)?,
            )
        } else {
            return None;
        }
    };

    let t1 = odb.peel_to_tree_oid(&oid_a)?;
    let t2 = odb.peel_to_tree_oid(&oid_b)?;
    if t1 == t2 {
        return emit_accel_raw_or_fallback(b"");
    }

    let mut changes = Vec::new();
    if odb.diff_trees_with_paths_checked(Some(&t1), Some(&t2), 8192, &mut changes)
        != odb::TreeDiffOutcome::Ok
    {
        return None;
    }
    if let Some(ref eps) = exact_paths {
        let is_gitlink_change = |ch: &odb::FileChange| -> bool {
            match *ch {
                odb::FileChange::Added { mode, .. } | odb::FileChange::Deleted { mode, .. } => {
                    odb::is_gitlink_mode(mode)
                }
                odb::FileChange::Modified {
                    old_mode, new_mode, ..
                } => odb::is_gitlink_mode(old_mode) || odb::is_gitlink_mode(new_mode),
            }
        };
        changes.retain(|pc| {
            eps.iter().any(|(ep, is_dir)| {
                if *is_dir {
                    (pc.path.starts_with(ep) && pc.path.get(ep.len()) == Some(&b'/'))
                        || (pc.path == *ep && is_gitlink_change(&pc.change))
                } else {
                    pc.path == *ep
                        || (pc.path.starts_with(ep) && pc.path.get(ep.len()) == Some(&b'/'))
                }
            })
        });
    }
    if changes.is_empty() {
        return emit_accel_raw_or_fallback(b"");
    }

    let mut adds = 0usize;
    let mut dels = 0usize;
    for pc in &changes {
        if !nul_term
            && pc
                .path
                .iter()
                .any(|&c| !(0x20..=0x7e).contains(&c) || c == b'"' || c == b'\\')
        {
            return None;
        }
        match pc.change {
            odb::FileChange::Added { mode, .. } => {
                if odb::is_gitlink_mode(mode) {
                    return None;
                }
                adds += 1;
            }
            odb::FileChange::Deleted { mode, .. } => {
                if odb::is_gitlink_mode(mode) {
                    return None;
                }
                dels += 1;
            }
            odb::FileChange::Modified {
                old_mode, new_mode, ..
            } => {
                if odb::is_gitlink_mode(old_mode)
                    || odb::is_gitlink_mode(new_mode)
                    || (old_mode & 0o170000) != (new_mode & 0o170000)
                {
                    return None;
                }
            }
        }
    }

    // Without `--no-renames`:
    // - `--name-only` only changes when a rename collapses `(deleted, added)` into `added` (`adds > 0 && dels > 0`);
    //   copy detection (`C100 src dst`) still prints only `dst`, identical to `A dst`.
    // - `--name-status` changes on renames (`adds > 0 && dels > 0`) or copies (`renames_copies && adds > 0`).
    let copy_limit_may_warn = repo.cfg.renames_copies && adds > 0 && {
        let lim = repo.cfg.rename_limit.and_then(Result::ok).unwrap_or(1000);
        lim <= 0 || adds.saturating_mul(changes.len()) > (lim as usize).saturating_mul(lim as usize)
    };
    let rename_may_change_output = if name_only {
        (adds > 0 && dels > 0) || copy_limit_may_warn
    } else {
        (adds > 0 && dels > 0) || (repo.cfg.renames_copies && adds > 0)
    };
    if !cli_no_renames && rename_may_change_output {
        return None;
    }

    changes.sort_by(|a, b| a.path.cmp(&b.path));
    let term = if nul_term { b'\0' } else { b'\n' };
    let mut out = Vec::with_capacity(changes.len() * 32);
    for pc in &changes {
        if name_status {
            let st = match pc.change {
                odb::FileChange::Added { .. } => b'A',
                odb::FileChange::Deleted { .. } => b'D',
                odb::FileChange::Modified { .. } => b'M',
            };
            out.push(st);
            out.push(if nul_term { b'\0' } else { b'\t' });
        }
        out.extend_from_slice(&pc.path);
        out.push(term);
    }
    let res = emit_accel_raw_or_fallback(&out);
    if res.is_some() {
        std::mem::forget(odb);
    }
    res
}
