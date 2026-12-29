//! Fast read-only Git subcommand dispatchers: in-process ODB/ref short-circuits (`odb_fast`)
//! and `ZGITIDX1` DAG/Bloom revision & range pruning (`pruned`).

mod odb_fast;
mod pruned;

use std::{
    env,
    ffi::OsString,
    io::IsTerminal,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use crate::{
    cli,
    guard::{self, direct_exec_git, reset_sigpipe_default, run_empty_tree_diff_singleflight},
    index::{MappedIndex, RepoContext},
    odb::{self, Oid20, hex_oid},
    stats,
    tools::{self, report_executed_route},
};

pub(super) struct ReadonlySplit<'a> {
    pub global_args: Vec<OsString>,
    pub cwd_ov: Vec<OsString>,
    pub gd_ov: Option<OsString>,
    pub cli_cfg: cli::ConfigFacts,
    pub saw_dash_c: bool,
    pub saw_nonbenign_dash_c: bool,
    pub sub_idx: usize,
    pub sub: &'a [u8],
    pub rest: &'a [OsString],
}

fn split_readonly_subcmd(args: &[OsString]) -> Option<ReadonlySplit<'_>> {
    let mut global_args = Vec::new();
    let mut cwd_ov = Vec::new();
    let mut gd_ov = None;
    let mut cli_cfg = cli::ConfigFacts::default();
    let mut saw_dash_c = false;
    let mut saw_nonbenign_dash_c = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let b = args[idx].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        if b == b"-C" {
            let v = args.get(idx + 1)?.clone();
            cwd_ov.push(v.clone());
            global_args.push(args[idx].clone());
            global_args.push(v);
            idx += 2;
        } else if b == b"--git-dir" {
            let v = args.get(idx + 1)?.clone();
            gd_ov = Some(v.clone());
            global_args.push(args[idx].clone());
            global_args.push(v);
            idx += 2;
        } else if b.starts_with(b"--git-dir=") {
            gd_ov = Some(cli::slice_os(&args[idx], 10));
            global_args.push(args[idx].clone());
            idx += 1;
        } else if b == b"-c" {
            let kv = args.get(idx + 1)?;
            let kvb = kv.as_encoded_bytes();
            match kvb.iter().position(|&c| c == b'=') {
                Some(eq) => cli_cfg.apply_dotted_opt(&kvb[..eq], Some(&kvb[eq + 1..])),
                None => cli_cfg.apply_dotted_opt(kvb, None),
            }
            saw_dash_c = true;
            if !cli::is_benign_blob_or_oid_dash_c(kvb) {
                saw_nonbenign_dash_c = true;
            }
            global_args.push(args[idx].clone());
            global_args.push(kv.clone());
            idx += 2;
        } else if matches!(
            b,
            b"--no-pager" | b"--no-optional-locks" | b"-P" | b"--paginate" | b"-p"
        ) {
            global_args.push(args[idx].clone());
            idx += 1;
        } else if b == b"--bare" {
            cli_cfg.set_bare(true);
            global_args.push(args[idx].clone());
            idx += 1;
        } else {
            return None;
        }
    }
    let sub = args.get(idx)?.as_encoded_bytes();
    Some(ReadonlySplit {
        global_args,
        cwd_ov,
        gd_ov,
        cli_cfg,
        saw_dash_c,
        saw_nonbenign_dash_c,
        sub_idx: idx,
        sub,
        rest: &args[idx + 1..],
    })
}

pub(crate) fn try_accelerated_readonly_subcmd(git_bin: &Path, args: &[OsString]) -> Option<i32> {
    if any_git_trace_enabled() {
        return None;
    }
    let sp = split_readonly_subcmd(args)?;
    if sp.cli_cfg.passthrough_only {
        return None;
    }
    match sp.sub {
        b"show" => odb_fast::try_accel_blob_show(git_bin, &sp, false)
            .or_else(|| odb_fast::try_accel_commit_show_or_log1(git_bin, &sp, false)),
        b"cat-file" => odb_fast::try_accel_blob_show(git_bin, &sp, true),
        b"rev-parse" => odb_fast::try_accel_rev_parse(git_bin, &sp),
        b"symbolic-ref" => odb_fast::try_accel_symbolic_ref(git_bin, &sp),
        b"show-ref" => odb_fast::try_accel_show_ref(git_bin, &sp),
        b"ls-tree" => odb_fast::try_accel_ls_tree(git_bin, &sp),
        b"merge-base" => pruned::try_accel_merge_base(git_bin, &sp),
        b"tag" => pruned::try_accel_ref_filter(git_bin, args, pruned::RefSubcmd::Tag, &sp),
        b"branch" => odb_fast::try_accel_branch_show_current(git_bin, &sp).or_else(|| {
            pruned::try_accel_ref_filter(git_bin, args, pruned::RefSubcmd::Branch, &sp)
        }),
        b"for-each-ref" => {
            pruned::try_accel_ref_filter(git_bin, args, pruned::RefSubcmd::ForEachRef, &sp)
        }
        b"blame" => pruned::try_accel_blame(git_bin, args, &sp),
        b"log" => pruned::try_accel_log_line_range(git_bin, args, &sp)
            .or_else(|| odb_fast::try_accel_commit_show_or_log1(git_bin, &sp, true)),
        b"last-modified" => pruned::try_accel_last_modified(git_bin, args, &sp),
        b"diff" => odb_fast::try_accel_diff_names(git_bin, &sp)
            .or_else(|| pruned::try_accel_diff_pickaxe(git_bin, args, &sp, false)),
        b"diff-tree" => pruned::try_accel_diff_pickaxe(git_bin, args, &sp, true),
        b"grep" => {
            if let Some(code) = pruned::try_accel_git_grep(git_bin, args, &sp) {
                return Some(code);
            }
            if cli::is_shareable_grep(sp.rest) {
                report_executed_route("singleflight-diff");
                return Some(run_empty_tree_diff_singleflight(git_bin, args));
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn emit_accel_raw_or_fallback(bytes: &[u8]) -> Option<i32> {
    if bytes.len() > 65_536 {
        guard::arm_process_orphan_guard();
    }
    reset_sigpipe_default();
    let code = guard::try_write_stdout_raw_or_fallback(bytes)?;
    tools::set_recorded_route_kind(stats::ROUTE_ACCEL_LOG);
    report_executed_route("accelerated-log");
    Some(code)
}

#[inline]
pub(super) fn emit_oid_line(oid: &Oid20) -> Option<i32> {
    let hex = odb::format_hex_oid(oid);
    let mut out = [0u8; 41];
    out[..40].copy_from_slice(&hex);
    out[40] = b'\n';
    emit_accel_raw_or_fallback(&out)
}

#[inline]
pub(super) fn explicit_paginate_on_tty(global_args: &[OsString]) -> bool {
    if !std::io::stdout().is_terminal() {
        return false;
    }
    let mut paginate = false;
    for g in global_args {
        match g.as_encoded_bytes() {
            b"-p" | b"--paginate" => paginate = true,
            b"-P" | b"--no-pager" => paginate = false,
            _ => {}
        }
    }
    paginate
}

#[inline]
pub(super) fn default_paginate_on_tty(global_args: &[OsString]) -> bool {
    if !std::io::stdout().is_terminal() {
        return false;
    }
    let mut no_pager = false;
    for g in global_args {
        match g.as_encoded_bytes() {
            b"-P" | b"--no-pager" => no_pager = true,
            b"-p" | b"--paginate" => no_pager = false,
            _ => {}
        }
    }
    !no_pager
}

pub(super) fn global_args_safe_for_odb_fast(global_args: &[OsString]) -> bool {
    let mut i = 0usize;
    while i < global_args.len() {
        let b = global_args[i].as_encoded_bytes();
        if matches!(b, b"-P" | b"--no-pager" | b"--no-optional-locks") {
            i += 1;
        } else if matches!(b, b"-C" | b"-c") {
            if i + 1 >= global_args.len() {
                return false;
            }
            i += 2;
        } else {
            return false;
        }
    }
    true
}

pub(crate) fn global_args_safe_for_quiet_setup(global_args: &[OsString]) -> bool {
    let mut i = 0usize;
    while i < global_args.len() {
        let b = global_args[i].as_encoded_bytes();
        if matches!(b, b"-P" | b"--no-pager" | b"--no-optional-locks") {
            i += 1;
        } else if b == b"-C" {
            if i + 1 >= global_args.len() {
                return false;
            }
            i += 2;
        } else {
            return false;
        }
    }
    true
}

/// `^rev`, `rev^!`, `rev^-` are checked by their bare name; `:/x`, `:!x`, `:^x` double as pathspecs.
pub(crate) fn rev_may_name_a_file(base: &Path, rev: &OsString) -> bool {
    let b = rev.as_encoded_bytes();
    let b = b.strip_prefix(b"^").unwrap_or(b);
    if b.starts_with(b":") {
        return true;
    }
    let end = b
        .windows(2)
        .position(|w| w == b"^!" || w == b"^-")
        .unwrap_or(b.len());
    // SAFETY: `b` comes from `rev.as_encoded_bytes()`; stripping leading ASCII `b"^"` and
    // slicing before ASCII `b"^!"` / `b"^-" ` splits exclusively on single-byte ASCII boundaries
    // (`0x00..=0x7f`), which preserves valid WTF-8 / OS-encoded byte sequences on all platforms.
    let name = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(&b[..end]) };
    match base.join(name).symlink_metadata() {
        Ok(_) => true,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    }
}

pub(crate) fn any_git_trace_enabled() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
        #[cfg(unix)]
        unsafe {
            unsafe extern "C" {
                static environ: *const *const libc::c_char;
            }
            let mut cur = environ;
            if cur.is_null() {
                return false;
            }
            while !(*cur).is_null() {
                let bytes = std::ffi::CStr::from_ptr(*cur).to_bytes();
                if let Some(rest) = bytes.strip_prefix(b"GIT_TRACE")
                    && let Some(eq) = rest.iter().position(|&b| b == b'=')
                    && !matches!(&rest[eq + 1..], b"" | b"0" | b"false" | b"FALSE")
                {
                    return true;
                }
                cur = cur.add(1);
            }
            false
        }
        #[cfg(not(unix))]
        {
            env::vars_os().any(|(k, v)| {
                k.as_encoded_bytes().starts_with(b"GIT_TRACE")
                    && !matches!(v.as_encoded_bytes(), b"" | b"0" | b"false" | b"FALSE")
            })
        }
    })
}

/// Shared single-rev or non-empty `A..B` resolver for p0-chain jump rewrites (`last-modified` & `log -L`).
pub(super) fn resolve_p0_jump_revs(
    mapped: &MappedIndex,
    repo: &RepoContext,
    rev_str: Option<&str>,
) -> Option<(Option<usize>, usize, Option<String>)> {
    let Some(rs) = rev_str else {
        let hc = mapped.lookup_oid(&repo.head_oid?)?;
        return Some((None, hc, None));
    };
    if rs.contains("...") {
        return None;
    }
    if let Some((lhs, rhs)) = rs.split_once("..") {
        let l_str = if lhs.is_empty() { "HEAD" } else { lhs };
        let r_str = if rhs.is_empty() { "HEAD" } else { rhs };
        let lc = mapped.resolve_rev_cid(repo, l_str)?;
        let rc = mapped.resolve_rev_cid(repo, r_str)?;
        if lc == rc || mapped.is_ancestor(rc, lc) != Some(false) {
            return None;
        }
        Some((Some(lc), rc, Some(hex_oid(&mapped.oid_at(lc)).to_string())))
    } else {
        Some((None, mapped.resolve_rev_cid(repo, rs)?, None))
    }
}

/// Verifies `exact_path` exists as a regular file or symlink in `start_cid`'s tree before rewriting
/// `<rev>` (`blame` & `log -L`), preserving Git's exact `<rev>` diagnostic on missing/directory paths.
pub(super) fn verify_start_commit_regular_file(
    repo: &RepoContext,
    mapped: &MappedIndex,
    start_cid: usize,
    exact_path: &[u8],
) -> bool {
    let Some(odb) = odb::GitOdb::open_fast(&repo.common_git_dir) else {
        return false;
    };
    let Some(start_tree) = odb.read_tree_oid_fast(&mapped.oid_at(start_cid)) else {
        return false;
    };
    let comps: Vec<&[u8]> = exact_path
        .split(|&c| c == b'/')
        .filter(|s| !s.is_empty())
        .collect();
    matches!(
        odb.lookup_tree_path_entry(&start_tree, &comps, false),
        Some(Some((mode, _))) if matches!(mode & 0o170000, 0o100000 | 0o120000)
    )
}

pub(super) fn attr_file_mentions_clean_conversion(p: &Path) -> bool {
    let bytes = match crate::sys::read_bounded_regular_file(p, 2 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    body.split(|&b| b == b'\n').any(|raw| {
        let t = raw.trim_ascii();
        if t.is_empty() || t.starts_with(b"#") {
            return false;
        }
        if t.starts_with(b"[attr]") {
            return true;
        }
        t.split(u8::is_ascii_whitespace)
            .skip(1)
            .filter(|s| !s.is_empty())
            .any(|tok| {
                let core = tok
                    .strip_prefix(b"-")
                    .or_else(|| tok.strip_prefix(b"!"))
                    .unwrap_or(tok);
                let name = core.split(|&c| c == b'=').next().unwrap_or(b"");
                matches!(
                    name,
                    b"filter" | b"ident" | b"working-tree-encoding" | b"crlf" | b"eol"
                ) || (name == b"text" && tok != b"text=auto" && tok != b"-text")
            })
    })
}

fn verify_clean_worktree_matches_commit_file(
    repo: &RepoContext,
    mapped: &MappedIndex,
    start_cid: usize,
    exact_path: &[u8],
    check_no_ref_collision: Option<&str>,
) -> bool {
    if repo.cfg.is_bare
        || repo.cfg.has_textconv_driver
        || env::var_os("GIT_ATTR_SOURCE").is_some()
        || repo.has_warn_worktree_gitattributes()
        || repo.has_live_astextplain_attr()
    {
        return false;
    }
    let Some(ref wt_root) = repo.worktree_root else {
        return false;
    };
    let Some(odb) = odb::GitOdb::open_fast(&repo.common_git_dir) else {
        return false;
    };
    if let Some(cand_ref) = check_no_ref_collision
        && (mapped.resolve_rev_cid(repo, cand_ref).is_some()
            || repo.resolve_rev_to_oid(&odb, cand_ref).is_some())
    {
        return false;
    }
    let Some(start_tree) = odb.read_tree_oid_fast(&mapped.oid_at(start_cid)) else {
        return false;
    };
    let comps: Vec<&[u8]> = exact_path
        .split(|&c| c == b'/')
        .filter(|s| !s.is_empty())
        .collect();
    let Some(Some((mode, head_blob_oid))) = odb.lookup_tree_path_entry(&start_tree, &comps, false)
    else {
        return false;
    };
    if (mode & 0o170000) != 0o100000 {
        return false;
    }
    if repo.dircache_stage0_oid_for_path(exact_path) != Some(head_blob_oid) {
        return false;
    }
    let Some(rel_path) = crate::sys::path_from_os_bytes(exact_path) else {
        return false;
    };
    let wt_file = wt_root.join(rel_path);
    if !wt_file
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 8 * 1024 * 1024)
    {
        return false;
    }
    let Ok(wt_bytes) = crate::sys::read_bounded_regular_file(&wt_file, 8 * 1024 * 1024) else {
        return false;
    };
    if wt_bytes.contains(&b'\r') {
        return false;
    }
    if attr_file_mentions_clean_conversion(&repo.common_git_dir.join("info/attributes"))
        || attr_file_mentions_clean_conversion(&repo.git_dir.join("info/attributes"))
        || attr_file_mentions_clean_conversion(&wt_root.join(".gitattributes"))
    {
        return false;
    }
    if comps.len() > 1 {
        let mut cur_dir = wt_root.clone();
        for dir_comp in &comps[..comps.len() - 1] {
            let Some(dp) = crate::sys::path_from_os_bytes(dir_comp) else {
                return false;
            };
            cur_dir.push(dp);
            if attr_file_mentions_clean_conversion(&cur_dir.join(".gitattributes")) {
                return false;
            }
        }
    }
    if let Some(ref af) = repo.cfg.attributes_file {
        let resolved = if af.is_absolute() {
            af.clone()
        } else {
            repo.work_base.join(af)
        };
        if attr_file_mentions_clean_conversion(&resolved) {
            return false;
        }
    } else {
        let user_cfg = env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| crate::sys::user_home_dir().map(|d| d.join(".config")));
        if let Some(uc) = user_cfg
            && attr_file_mentions_clean_conversion(&uc.join("git/attributes"))
        {
            return false;
        }
    }
    odb::hash_blob_oid(&wt_bytes) == head_blob_oid
}

fn is_small_header_only_log(rest: &[OsString]) -> bool {
    let mut small_n = false;
    let mut i = 0usize;
    while i < rest.len() {
        let b = rest[i].as_encoded_bytes();
        if b == b"--" {
            break;
        }
        if b == b"-n" || b == b"--max-count" {
            let Some(v) = rest.get(i + 1) else {
                return false;
            };
            let Ok(s) = std::str::from_utf8(v.as_encoded_bytes()) else {
                return false;
            };
            let Ok(n) = s.parse::<usize>() else {
                return false;
            };
            if !(1..=64).contains(&n) {
                return false;
            }
            small_n = true;
            i += 2;
            continue;
        }
        if let Some(nb) = b
            .strip_prefix(b"-n")
            .or_else(|| b.strip_prefix(b"--max-count="))
            .filter(|x| !x.is_empty())
        {
            let Ok(s) = std::str::from_utf8(nb) else {
                return false;
            };
            let Ok(n) = s.parse::<usize>() else {
                return false;
            };
            if !(1..=64).contains(&n) {
                return false;
            }
            small_n = true;
            i += 1;
            continue;
        }
        if b.len() > 1 && b[0] == b'-' && b[1..].iter().all(u8::is_ascii_digit) {
            let Ok(s) = std::str::from_utf8(&b[1..]) else {
                return false;
            };
            let Ok(n) = s.parse::<usize>() else {
                return false;
            };
            if !(1..=64).contains(&n) {
                return false;
            }
            small_n = true;
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"--oneline"
                | b"--abbrev-commit"
                | b"--no-abbrev-commit"
                | b"--decorate"
                | b"--no-decorate"
                | b"--color"
                | b"--no-color"
                | b"-s"
                | b"--no-patch"
                | b"--no-ext-diff"
                | b"--no-textconv"
                | b"--first-parent"
                | b"--no-merges"
                | b"--reverse"
                | b"--topo-order"
                | b"--date-order"
        ) || b.starts_with(b"--format=")
            || b.starts_with(b"--pretty=")
            || b.starts_with(b"--date=")
            || b.starts_with(b"--decorate=")
            || b.starts_with(b"--color=")
            || b.starts_with(b"--abbrev=")
            || b.strip_prefix(b"--skip=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
            || !b.starts_with(b"-")
        {
            i += 1;
            continue;
        }
        return false;
    }
    small_n
}

pub(crate) fn try_fast_tiny_plumbing(
    git_bin: &Path,
    args: &[OsString],
    fast_stock_git: bool,
) -> Option<i32> {
    if !fast_stock_git {
        return None;
    }
    let mut idx = 0usize;
    while idx < args.len() {
        let b = args[idx].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        if matches!(b, b"-C" | b"--git-dir" | b"--work-tree" | b"-c") {
            if idx + 1 >= args.len() {
                return None;
            }
            idx += 2;
        } else if b.starts_with(b"--git-dir=")
            || b.starts_with(b"--work-tree=")
            || matches!(b, b"--no-pager" | b"--no-optional-locks" | b"--bare")
        {
            idx += 1;
        } else {
            return None;
        }
    }
    let sub = args.get(idx)?.as_encoded_bytes();
    let rest = &args[idx + 1..];
    if rest.len() > 8 {
        return None;
    }
    if rest.iter().any(|a| {
        let b = a.as_encoded_bytes();
        b.starts_with(b"--all")
            || b.starts_with(b"--branches")
            || b.starts_with(b"--tags")
            || b.starts_with(b"--remotes")
            || b.starts_with(b"--glob")
            || b == b"--stdin"
    }) {
        return None;
    }
    let ok_sub = match sub {
        b"rev-parse" | b"describe" | b"symbolic-ref" | b"name-rev" | b"merge-base"
        | b"check-ref-format" | b"var" => true,
        b"branch" => rest.len() == 1 && rest[0].as_encoded_bytes() == b"--show-current",
        b"show-ref" => rest
            .iter()
            .any(|a| matches!(a.as_encoded_bytes(), b"--verify" | b"-q" | b"--quiet")),
        b"config" => {
            rest.len() <= 6
                && rest
                    .iter()
                    .any(|a| matches!(a.as_encoded_bytes(), b"--get" | b"--get-colorbool"))
                && !rest
                    .iter()
                    .any(|a| matches!(a.as_encoded_bytes(), b"-l" | b"--list" | b"--get-regexp"))
        }
        b"cat-file" => {
            rest.iter()
                .any(|a| matches!(a.as_encoded_bytes(), b"-e" | b"-t" | b"-s"))
                && !rest
                    .iter()
                    .any(|a| a.as_encoded_bytes().starts_with(b"--batch"))
        }
        b"show" => {
            rest.iter()
                .any(|a| matches!(a.as_encoded_bytes(), b"-s" | b"--no-patch"))
                && !rest.iter().any(|a| {
                    let b = a.as_encoded_bytes();
                    matches!(
                        b,
                        b"-p"
                            | b"-u"
                            | b"--patch"
                            | b"--stat"
                            | b"--numstat"
                            | b"--shortstat"
                            | b"--raw"
                            | b"--name-only"
                            | b"--name-status"
                    ) || b.starts_with(b"--stat=")
                        || b.starts_with(b"-U")
                        || b.starts_with(b"--unified")
                })
        }
        b"log" => is_small_header_only_log(rest),
        _ => false,
    };
    if !ok_sub
        || env::var_os("ZGIT_PIPE_STALL_SECS").is_some()
        || env::var_os("ZGIT_ORPHAN_STALL_SECS").is_some()
        || guard::is_already_orphaned()
        || any_git_trace_enabled()
    {
        return None;
    }
    report_executed_route("guarded-passthrough");
    stats::record_exec_handoff(args, stats::CNT_FAST_PLUMBING, stats::ROUTE_FAST_PLUMBING);
    direct_exec_git(git_bin, args, None)
}
