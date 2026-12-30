//! Fast read-only Git subcommand dispatchers: in-process ODB/ref short-circuits (`odb_fast`)
//! and `ZGITIDX1` DAG/Bloom revision, blame, line-range, and grep pruning (`pruned`, `pruned_grep`).

mod odb_fast;
mod pruned;
mod pruned_grep;
mod zero_hit;

pub(crate) use zero_hit::try_accel_rev_list_count;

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
    index::{self, MappedIndex, RepoContext},
    odb::{self, ObjKind, Oid20, hex_oid},
    stats,
    tools::{self, report_executed_route},
};

#[inline]
pub(crate) fn flag_in(b: &[u8], ws_sep: &str) -> bool {
    !b.is_empty()
        && ws_sep.as_bytes().split(u8::is_ascii_whitespace).any(|f| !f.is_empty() && f == b)
}

#[inline]
pub(crate) fn has_any_prefix(b: &[u8], ws_sep: &str) -> bool {
    ws_sep.as_bytes().split(u8::is_ascii_whitespace).any(|p| !p.is_empty() && b.starts_with(p))
}

#[inline]
pub(crate) fn is_ascii_digits_bounded(d: &[u8], max_len: usize) -> bool {
    !d.is_empty() && d.len() <= max_len && d.iter().all(u8::is_ascii_digit)
}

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

impl ReadonlySplit<'_> {
    #[inline]
    pub(super) fn has_env_gd_wt_or_nonbenign_c(&self) -> bool {
        self.saw_nonbenign_dash_c
            || self.gd_ov.is_some()
            || env::var_os("GIT_DIR").is_some()
            || env::var_os("GIT_WORK_TREE").is_some()
            || explicit_paginate_on_tty(&self.global_args)
    }

    pub(super) fn resolve_trusted_repo(&self, bin: &Path) -> Option<RepoContext> {
        RepoContext::resolve(
            bin,
            &self.global_args,
            &self.cwd_ov,
            self.gd_ov.as_ref(),
            &self.cli_cfg,
        )
        .filter(RepoContext::is_trusted_same_owner_worktree)
    }

    pub(super) fn resolve_trusted_refs_repo(
        &self,
        bin: &Path,
        allow_gd: bool,
    ) -> Option<RepoContext> {
        let gd = if allow_gd { self.gd_ov.as_ref() } else { None };
        RepoContext::resolve_refs_only(bin, &self.global_args, &self.cwd_ov, gd, &self.cli_cfg)
            .filter(RepoContext::is_trusted_same_owner_worktree)
    }

    pub(super) fn resolve_trusted_worktree_repo(&self, bin: &Path) -> Option<RepoContext> {
        RepoContext::resolve_worktree_only(
            bin,
            &self.global_args,
            &self.cwd_ov,
            None,
            &self.cli_cfg,
        )
        .filter(RepoContext::is_trusted_same_owner_worktree)
    }
}

fn split_readonly_subcmd(args: &[OsString]) -> Option<ReadonlySplit<'_>> {
    let (mut global_args, mut cwd_ov, mut gd_ov) = (Vec::new(), Vec::new(), None);
    let mut cli_cfg = cli::ConfigFacts::default();
    let (mut saw_dash_c, mut saw_nonbenign_dash_c, mut idx) = (false, false, 0usize);
    while idx < args.len() {
        let b = args[idx].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        if b == b"-C" || b == b"--git-dir" {
            let v = args.get(idx + 1)?.clone();
            if b == b"-C" {
                cwd_ov.push(v.clone())
            } else {
                gd_ov = Some(v.clone())
            };
            global_args.extend([args[idx].clone(), v]);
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
            saw_nonbenign_dash_c |= !cli::is_benign_blob_or_oid_dash_c(kvb);
            global_args.extend([args[idx].clone(), kv.clone()]);
            idx += 2;
        } else if flag_in(b, "--no-pager --no-optional-locks -P --paginate -p --bare") {
            if b == b"--bare" {
                cli_cfg.set_bare(true);
            }
            global_args.push(args[idx].clone());
            idx += 1;
        } else {
            return None;
        }
    }
    Some(ReadonlySplit {
        global_args,
        cwd_ov,
        gd_ov,
        cli_cfg,
        saw_dash_c,
        saw_nonbenign_dash_c,
        sub_idx: idx,
        sub: args.get(idx)?.as_encoded_bytes(),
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
    let spawns_before = guard::child_spawn_count();
    let code = match sp.sub {
        b"show" => odb_fast::try_accel_blob_show(git_bin, &sp, false)
            .or_else(|| odb_fast::try_accel_commit_show_or_log1(git_bin, &sp, false)),
        b"cat-file" => odb_fast::try_accel_blob_show(git_bin, &sp, true),
        b"rev-parse" => odb_fast::try_accel_rev_parse(git_bin, &sp),
        b"symbolic-ref" => odb_fast::try_accel_symbolic_ref(git_bin, &sp),
        b"show-ref" => odb_fast::try_accel_show_ref(git_bin, &sp),
        b"ls-tree" => odb_fast::try_accel_ls_tree(git_bin, &sp),
        b"ls-files" => try_accel_ls_files(git_bin, &sp),
        b"merge-base" => pruned::try_accel_merge_base(git_bin, &sp),
        b"tag" => pruned::try_accel_ref_filter(git_bin, args, pruned::RefSubcmd::Tag, &sp),
        b"branch" => odb_fast::try_accel_branch_show_current(git_bin, &sp).or_else(|| {
            pruned::try_accel_ref_filter(git_bin, args, pruned::RefSubcmd::Branch, &sp)
        }),
        b"for-each-ref" => {
            pruned::try_accel_ref_filter(git_bin, args, pruned::RefSubcmd::ForEachRef, &sp)
        }
        b"blame" => pruned_grep::try_accel_blame(git_bin, args, &sp),
        b"log" => pruned_grep::try_accel_log_line_range(git_bin, args, &sp)
            .or_else(|| odb_fast::try_accel_commit_show_or_log1(git_bin, &sp, true)),
        b"last-modified" => pruned::try_accel_last_modified(git_bin, args, &sp),
        b"diff" => odb_fast::try_accel_diff_names(git_bin, &sp)
            .or_else(|| pruned::try_accel_diff_pickaxe(git_bin, args, &sp, false)),
        b"diff-tree" => odb_fast::try_accel_diff_tree_names(git_bin, &sp)
            .or_else(|| pruned::try_accel_diff_pickaxe(git_bin, args, &sp, true)),
        b"grep" => pruned_grep::try_accel_git_grep(git_bin, args, &sp).or_else(|| {
            cli::is_shareable_grep(sp.rest).then(|| {
                report_executed_route("singleflight-diff");
                run_empty_tree_diff_singleflight(git_bin, args)
            })
        }),
        _ => None,
    }?;
    // Rewrite-and-run accelerations also report `accelerated-log`; only child-free answers are in-process.
    if tools::get_recorded_route_kind() == stats::ROUTE_ACCEL_LOG
        && spawns_before == guard::child_spawn_count()
    {
        tools::set_recorded_route_kind(stats::ROUTE_INPROC_PLUMBING);
    }
    Some(code)
}

/// Zero-spawn `ls-files [-c|--cached] [-z] [--full-name]` from a clean stage-0 `.git/index`.
/// Defers on pathspecs, other flags, unmerged/split/sparse indexes, and paths Git would C-quote.
fn try_accel_ls_files(git_bin: &Path, sp: &ReadonlySplit<'_>) -> Option<i32> {
    if sp.has_env_gd_wt_or_nonbenign_c()
        || !global_args_safe_for_odb_fast(&sp.global_args)
        || env::var_os("GIT_INDEX_FILE").is_some()
    {
        return None;
    }
    let (mut nul, mut full_name) = (false, false);
    for a in sp.rest {
        match a.as_encoded_bytes() {
            b"--cached" => {}
            b"--full-name" => full_name = true,
            [b'-', short @ ..]
                if !short.is_empty() && short.iter().all(|c| matches!(c, b'c' | b'z')) =>
            {
                nul |= short.contains(&b'z');
            }
            _ => return None,
        }
    }
    let repo = sp.resolve_trusted_worktree_repo(git_bin)?;
    if repo.cfg.has_pager_subcmd_cfg && default_paginate_on_tty(&sp.global_args) {
        return None;
    }
    // Both paths are canonical, so this is the same prefix Git filters the listing by.
    let rel = repo.work_base.strip_prefix(repo.worktree_root.as_ref()?).ok()?;
    let mut prefix = rel.as_os_str().as_encoded_bytes().to_vec();
    if !prefix.is_empty() {
        if !full_name
            || cfg!(windows)
            || (repo.cfg.effective_precompose_unicode() && !prefix.is_ascii())
        {
            return None;
        }
        prefix.push(b'/');
    }
    let bytes =
        crate::sys::read_bounded_regular_file(&repo.git_dir.join("index"), 64 << 20).ok()?;
    let (mut out, term) = (Vec::with_capacity(bytes.len() / 2), if nul { b'\0' } else { b'\n' });
    let deferred = index::scan_dircache_bytes(&bytes, usize::MAX, |path, mode, stage, _, _| {
        // Git dies when run inside an unpopulated submodule; let it.
        let inside_gitlink = mode & 0o170000 == 0o160000
            && prefix.strip_prefix(path).is_some_and(|r| r.starts_with(b"/"));
        let quoted =
            !nul && path.iter().any(|&c| !(0x20..0x7f).contains(&c) || c == b'"' || c == b'\\');
        let defer = stage != 0 || inside_gitlink || quoted;
        if !defer && path.starts_with(&prefix) {
            out.extend_from_slice(path);
            out.push(term);
        }
        defer
    })?;
    if deferred {
        return None;
    }
    emit_accel_raw_or_fallback(&out)
}

#[inline]
pub(super) fn finish_accel_code(route_kind: u16, code: i32) -> Option<i32> {
    tools::set_recorded_route_kind(route_kind);
    report_executed_route("accelerated-log");
    Some(code)
}

pub(crate) fn emit_accel_raw_or_fallback(bytes: &[u8]) -> Option<i32> {
    if bytes.len() > 65_536 {
        guard::arm_process_orphan_guard();
    }
    reset_sigpipe_default();
    finish_accel_code(stats::ROUTE_ACCEL_LOG, guard::try_write_stdout_raw_or_fallback(bytes)?)
}

#[inline]
pub(super) fn emit_oid_line(oid: &Oid20) -> Option<i32> {
    let mut out = [0u8; 41];
    out[..40].copy_from_slice(&odb::format_hex_oid(oid));
    out[40] = b'\n';
    emit_accel_raw_or_fallback(&out)
}

#[inline]
pub(super) fn split_at_dashdash(rest: &[OsString]) -> (&[OsString], &[OsString], Option<usize>) {
    match rest.iter().position(|a| a.as_encoded_bytes() == b"--") {
        Some(p) => (&rest[..p], &rest[p + 1..], Some(p)),
        None => (rest, &[], None),
    }
}

#[inline]
pub(super) fn open_index_or_autowarm(git_bin: &Path, repo: &RepoContext) -> Option<MappedIndex> {
    let mapped = repo.open_any_valid_index(git_bin);
    if mapped.is_none() {
        index::maybe_spawn_background_autowarm(git_bin, repo);
    }
    mapped
}

pub(super) fn split_valid_dot_range(s: &str) -> Option<(&str, &str, bool)> {
    let (lhs, rhs, is_sym) = s
        .split_once("...")
        .map(|(l, r)| (l, r, true))
        .or_else(|| s.split_once("..").map(|(l, r)| (l, r, false)))?;
    if (lhs.is_empty() && rhs.is_empty())
        || lhs.ends_with('.')
        || rhs.starts_with('.')
        || rhs.contains("..")
    {
        return None;
    }
    Some((
        if lhs.is_empty() { "HEAD" } else { lhs },
        if rhs.is_empty() { "HEAD" } else { rhs },
        is_sym,
    ))
}

fn tty_paginate_state(global_args: &[OsString], mut paginate: bool) -> bool {
    if !std::io::stdout().is_terminal() {
        return false;
    }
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
pub(super) fn explicit_paginate_on_tty(global_args: &[OsString]) -> bool {
    tty_paginate_state(global_args, false)
}

#[inline]
pub(super) fn default_paginate_on_tty(global_args: &[OsString]) -> bool {
    tty_paginate_state(global_args, true)
}

fn global_args_safe_inner(global_args: &[OsString], allow_dash_c: bool) -> bool {
    let mut i = 0usize;
    while i < global_args.len() {
        let b = global_args[i].as_encoded_bytes();
        if matches!(b, b"-P" | b"--no-pager" | b"--no-optional-locks") {
            i += 1;
        } else if (b == b"-C" || (allow_dash_c && b == b"-c")) && i + 1 < global_args.len() {
            i += 2;
        } else {
            return false;
        }
    }
    true
}

pub(super) fn global_args_safe_for_odb_fast(global_args: &[OsString]) -> bool {
    global_args_safe_inner(global_args, true)
}

pub(crate) fn global_args_safe_for_quiet_setup(global_args: &[OsString]) -> bool {
    global_args_safe_inner(global_args, false)
}

/// `^rev`, `rev^!`, `rev^-` are checked by their bare name; `:/x`, `:!x`, `:^x` double as pathspecs.
pub(crate) fn rev_may_name_a_file(base: &Path, rev: &OsString) -> bool {
    let b = rev.as_encoded_bytes();
    let b = b.strip_prefix(b"^").unwrap_or(b);
    if b.starts_with(b":") {
        return true;
    }
    let end = b.windows(2).position(|w| w == b"^!" || w == b"^-").unwrap_or(b.len());
    // SAFETY: stripping ASCII `b"^"` and slicing before ASCII `b"^!"`/`b"^-" ` splits on ASCII boundaries.
    let name = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(&b[..end]) };
    !matches!(base.join(name).symlink_metadata(), Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory))
}

pub(crate) fn any_git_trace_enabled() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let is_active = |v: &[u8]| !v.is_empty() && v != b"0" && !v.eq_ignore_ascii_case(b"false");
        #[cfg(unix)]
        unsafe {
            unsafe extern "C" {
                static environ: *const *const libc::c_char;
            }
            let mut cur = environ;
            while !cur.is_null() && !(*cur).is_null() {
                let bytes = std::ffi::CStr::from_ptr(*cur).to_bytes();
                if let Some(rest) = bytes.strip_prefix(b"GIT_TRACE")
                    && let Some(eq) = rest.iter().position(|&b| b == b'=')
                    && is_active(&rest[eq + 1..])
                {
                    return true;
                }
                cur = cur.add(1);
            }
            false
        }
        #[cfg(not(unix))]
        env::vars_os().any(|(k, v)| {
            k.as_encoded_bytes().starts_with(b"GIT_TRACE") && is_active(v.as_encoded_bytes())
        })
    })
}

/// Shared single-rev or non-empty `A..B` resolver for first-parent chain jump rewrites (`last-modified` & `log -L`).
pub(super) fn resolve_fp_jump_revs(
    m: &MappedIndex,
    repo: &RepoContext,
    rev: Option<&str>,
) -> Option<(Option<usize>, usize, Option<String>)> {
    let Some(rs) = rev else {
        let cid = m.lookup_oid(&repo.head_oid?)?;
        return (!m.has_corrupt_block()).then_some((None, cid, None));
    };
    (!rs.contains("...")).then_some(())?;
    if let Some((lhs, rhs)) = rs.split_once("..") {
        let (lc, rc) = (
            m.resolve_rev_cid(repo, if lhs.is_empty() { "HEAD" } else { lhs })?,
            m.resolve_rev_cid(repo, if rhs.is_empty() { "HEAD" } else { rhs })?,
        );
        if lc != rc && m.is_ancestor(rc, lc) == Some(false) {
            let l_oid = m.checked_oid_at(lc)?;
            (!m.has_corrupt_block()).then(|| (Some(lc), rc, Some(hex_oid(&l_oid).to_string())))
        } else {
            None
        }
    } else {
        let cid = m.resolve_rev_cid(repo, rs)?;
        (!m.has_corrupt_block()).then_some((None, cid, None))
    }
}

/// Whether stock `git` will be able to load `oid` as a blob. A missing or corrupt one makes it
/// print the revision it was given, so callers must not have swapped that revision beforehand.
fn blob_is_loadable(odb: &odb::GitOdb, oid: &Oid20) -> bool {
    match odb.read_object_header_info(oid) {
        Some((ObjKind::Blob, len)) if len <= 8 * 1024 * 1024 => odb.read_object(oid).is_some(),
        Some((ObjKind::Blob, _)) => true,
        _ => false,
    }
}

/// Verifies `exact_path` exists as a loadable regular file or symlink in `start_cid`'s tree before
/// rewriting `<rev>`.
pub(super) fn verify_start_regular_file(
    repo: &RepoContext,
    m: &MappedIndex,
    start_cid: usize,
    exact_path: &[u8],
) -> bool {
    let Some(start_oid) = m.checked_oid_at(start_cid) else { return false };
    let Some(odb) = odb::GitOdb::open_fast(&repo.common_git_dir) else { return false };
    let Some(start_tree) = odb.read_tree_oid_fast(&start_oid) else { return false };
    let comps: Vec<&[u8]> = exact_path.split(|&c| c == b'/').filter(|s| !s.is_empty()).collect();
    !m.has_corrupt_block()
        && matches!(odb.lookup_tree_path_entry(&start_tree, &comps, false), Some(Some((mode, oid))) if matches!(mode & 0o170000, 0o100000 | 0o120000) && blob_is_loadable(&odb, &oid))
}

pub(super) fn attr_file_mentions_clean_conversion(p: &Path) -> bool {
    let bytes = match crate::sys::read_bounded_regular_file(p, 2 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes).split(|&b| b == b'\n').any(|raw| {
        let t = raw.trim_ascii();
        !t.is_empty()
            && !t.starts_with(b"#")
            && (t.starts_with(b"[attr]")
                || t.split(u8::is_ascii_whitespace).skip(1).filter(|s| !s.is_empty()).any(|tok| {
                    let core =
                        tok.strip_prefix(b"-").or_else(|| tok.strip_prefix(b"!")).unwrap_or(tok);
                    let name = core.split(|&c| c == b'=').next().unwrap_or(b"");
                    matches!(
                        name,
                        b"filter" | b"ident" | b"working-tree-encoding" | b"crlf" | b"eol"
                    ) || (name == b"text" && tok != b"text=auto" && tok != b"-text")
                }))
    })
}

pub(super) fn verify_clean_wt_file(
    repo: &RepoContext,
    m: &MappedIndex,
    cid: usize,
    path: &[u8],
    no_ref_col: Option<&str>,
) -> bool {
    (|| -> Option<bool> {
        if repo.cfg.is_bare
            || repo.cfg.has_textconv_driver
            || env::var_os("GIT_ATTR_SOURCE").is_some()
            || repo.has_warn_worktree_gitattributes()
            || repo.has_live_astextplain_attr()
        {
            return Some(false);
        }
        let wt_root = repo.worktree_root.as_ref()?;
        let odb = odb::GitOdb::open_fast(&repo.common_git_dir)?;
        if let Some(cand_ref) = no_ref_col
            && (m.resolve_rev_cid(repo, cand_ref).is_some()
                || m.has_corrupt_block()
                || repo.resolve_rev_to_oid(&odb, cand_ref).is_some())
        {
            return Some(false);
        }
        let start_oid = m.checked_oid_at(cid)?;
        let start_tree = odb.read_tree_oid_fast(&start_oid)?;
        let comps: Vec<&[u8]> = path.split(|&c| c == b'/').filter(|s| !s.is_empty()).collect();
        let (mode, head_blob_oid) = odb.lookup_tree_path_entry(&start_tree, &comps, false)??;
        if (mode & 0o170000) != 0o100000
            || repo.dircache_stage0_oid_for_path(path) != Some(head_blob_oid)
            || !blob_is_loadable(&odb, &head_blob_oid)
        {
            return Some(false);
        }
        let wt_file = wt_root.join(crate::sys::path_from_os_bytes(path)?);
        if !wt_file.symlink_metadata().is_ok_and(|md| md.is_file() && md.len() <= 8 * 1024 * 1024) {
            return Some(false);
        }
        let wt_bytes = crate::sys::read_bounded_regular_file(&wt_file, 8 * 1024 * 1024).ok()?;
        if wt_bytes.contains(&b'\r')
            || attr_file_mentions_clean_conversion(&repo.common_git_dir.join("info/attributes"))
            || attr_file_mentions_clean_conversion(&repo.git_dir.join("info/attributes"))
            || attr_file_mentions_clean_conversion(&wt_root.join(".gitattributes"))
        {
            return Some(false);
        }
        let mut cur_dir = wt_root.clone();
        for dir_comp in comps.iter().take(comps.len().saturating_sub(1)) {
            cur_dir.push(crate::sys::path_from_os_bytes(dir_comp)?);
            if attr_file_mentions_clean_conversion(&cur_dir.join(".gitattributes")) {
                return Some(false);
            }
        }
        let user_attr = match &repo.cfg.attributes_file {
            Some(af) => Some(if af.is_absolute() { af.clone() } else { repo.work_base.join(af) }),
            None => env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| crate::sys::user_home_dir().map(|d| d.join(".config")))
                .map(|uc| uc.join("git/attributes")),
        };
        if user_attr.is_some_and(|p| attr_file_mentions_clean_conversion(&p)) {
            return Some(false);
        }
        Some(!m.has_corrupt_block() && odb::hash_blob_oid(&wt_bytes) == head_blob_oid)
    })()
    .unwrap_or(false)
}

fn is_small_header_only_log(rest: &[OsString]) -> bool {
    const SAFE_FLAGS: &str = "--oneline --abbrev-commit --no-abbrev-commit --decorate --no-decorate \
        --color --no-color -s --no-patch --no-ext-diff --no-textconv --first-parent --no-merges \
        --reverse --topo-order --date-order";
    const SAFE_PFX: &str = "--format= --pretty= --date= --decorate= --color= --abbrev=";
    let parse_n64 = |nb: &[u8]| {
        std::str::from_utf8(nb)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|n| (1..=64).contains(&n))
    };
    let (mut small_n, mut i) = (false, 0usize);
    while i < rest.len() {
        let b = rest[i].as_encoded_bytes();
        if b == b"--" {
            break;
        }
        if b == b"-n" || b == b"--max-count" {
            if !rest.get(i + 1).is_some_and(|v| parse_n64(v.as_encoded_bytes())) {
                return false;
            }
            small_n = true;
            i += 2;
        } else if let Some(nb) = b
            .strip_prefix(b"-n")
            .or_else(|| b.strip_prefix(b"--max-count="))
            .or_else(|| {
                (b.len() > 1 && b[0] == b'-' && b[1..].iter().all(u8::is_ascii_digit))
                    .then(|| &b[1..])
            })
            .filter(|x| !x.is_empty())
        {
            if !parse_n64(nb) {
                return false;
            }
            small_n = true;
            i += 1;
        } else if !b.starts_with(b"-")
            || flag_in(b, SAFE_FLAGS)
            || has_any_prefix(b, SAFE_PFX)
            || b.strip_prefix(b"--skip=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
        {
            i += 1;
        } else {
            return false;
        }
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
        if matches!(b, b"-C" | b"--git-dir" | b"--work-tree" | b"-c") && idx + 1 < args.len() {
            idx += 2;
        } else if has_any_prefix(b, "--git-dir= --work-tree=")
            || flag_in(b, "--no-pager --no-optional-locks --bare")
        {
            idx += 1;
        } else {
            return None;
        }
    }
    let (sub, rest) = (args.get(idx)?.as_encoded_bytes(), &args[idx + 1..]);
    if rest.len() > 8
        || rest.iter().any(|a| {
            a.as_encoded_bytes() == b"--stdin"
                || has_any_prefix(a.as_encoded_bytes(), "--all --branches --tags --remotes --glob")
        })
    {
        return None;
    }
    let ok_sub = match sub {
        b"rev-parse" | b"describe" | b"symbolic-ref" | b"name-rev" | b"merge-base"
        | b"check-ref-format" | b"var" => true,
        b"branch" => rest.len() == 1 && rest[0].as_encoded_bytes() == b"--show-current",
        b"show-ref" => rest.iter().any(|a| flag_in(a.as_encoded_bytes(), "--verify -q --quiet")),
        b"config" => {
            rest.len() <= 6
                && rest.iter().any(|a| flag_in(a.as_encoded_bytes(), "--get --get-colorbool"))
                && !rest.iter().any(|a| flag_in(a.as_encoded_bytes(), "-l --list --get-regexp"))
        }
        b"cat-file" => {
            rest.iter().any(|a| flag_in(a.as_encoded_bytes(), "-e -t -s"))
                && !rest.iter().any(|a| a.as_encoded_bytes().starts_with(b"--batch"))
        }
        b"show" => rest.iter().any(|a| flag_in(a.as_encoded_bytes(), "-s --no-patch"))
            && !rest.iter().any(|a| {
                let b = a.as_encoded_bytes();
                flag_in(
                    b,
                    "-p -u --patch --stat --numstat --shortstat --raw --name-only --name-status",
                ) || has_any_prefix(b, "--stat= -U --unified")
            }),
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
