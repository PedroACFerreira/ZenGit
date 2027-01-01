//! Zero-hit setup validation, `quiet-setups` / `rename-warns` caches, `--count` fast path,
//! final render dispatch, and metadata walk-arg normalization for `git log` / `git rev-list`.

use std::{
    env,
    ffi::OsString,
    fs,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    process::Output,
};

use crate::{
    auth::{cache_secret_for_file, keyed_fast_hash64, siphash24_keyed},
    cli::{self, LogPlan},
    guard::{self, run_git_supervised, run_git_supervised_with_fallback},
    index::{self, QueryPolicy, open_pending_head_window},
    odb::{self, Oid20, hex_oid, serialize_oids_hex_lines},
    plumbing::{
        any_git_trace_enabled, emit_accel_raw_or_fallback, flag_in,
        global_args_safe_for_quiet_setup, has_any_prefix, is_ascii_digits_bounded,
    },
    regex_valid::{is_valid_posix_ere, is_valid_posix_regex},
    render::{
        build_render_argv, build_shortlog_render_argv, build_single_oid_render_argv,
        build_zero_walk_validation_argv, emit_stderr_warn, render_with_merged_warn,
        spawn_piped_git,
    },
    stats,
    sys::{
        cache_root_dir, create_private_dir_all, le_u16, le_u64, open_private_ro, open_private_rw,
        read_exact_at_file, user_home_dir, write_all_at_file,
    },
    tools::{self, report_executed_route},
};

use super::{LogEnv, WalkOutcome};

fn push_one_meta(buf: &mut Vec<u8>, m: &fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for v in [m.dev(), m.ino(), m.len(), m.mtime() as u64, m.mtime_nsec() as u64] {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        buf.extend_from_slice(&m.len().to_le_bytes());
        let ns = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        buf.extend_from_slice(&ns.to_le_bytes());
    }
}

fn push_meta_stamp(buf: &mut Vec<u8>, p: &Path) {
    let Ok(lm) = fs::symlink_metadata(p) else {
        buf.push(0);
        return;
    };
    if lm.file_type().is_symlink() {
        buf.push(2);
        push_one_meta(buf, &lm);
        match fs::metadata(p) {
            Ok(tm) => {
                buf.push(1);
                push_one_meta(buf, &tm);
            }
            Err(_) => buf.push(0),
        }
    } else {
        buf.push(1);
        push_one_meta(buf, &lm);
    }
}

fn append_setup_key_prefix(rk: &mut Vec<u8>, e: LogEnv<'_>, include_locale: bool) {
    let repo = e.repo;
    let wt_root = repo.worktree_root.as_deref().unwrap_or(&repo.work_base);
    rk.extend_from_slice(&repo.cfg.config_hash.to_le_bytes());
    rk.extend_from_slice(e.git_bin.as_os_str().as_encoded_bytes());
    rk.push(0);
    push_meta_stamp(rk, e.git_bin);
    for dir in [&repo.common_git_dir, &repo.git_dir, wt_root] {
        rk.extend_from_slice(dir.as_os_str().as_encoded_bytes());
        rk.push(0);
    }
    let mut vars: Vec<_> = env::vars_os()
        .filter_map(|(k, v)| {
            let raw_kb = k.as_encoded_bytes();
            let upper;
            let kb = if cfg!(windows) {
                upper = raw_kb.to_ascii_uppercase();
                upper.as_slice()
            } else {
                raw_kb
            };
            let git_v = kb.starts_with(b"GIT_")
                && kb != b"GIT_PAGER"
                && !has_any_prefix(kb, "GIT_AUTHOR_ GIT_COMMITTER_");
            let keep = git_v
                || flag_in(kb, "HOME USERPROFILE HOMEDRIVE HOMEPATH XDG_CONFIG_HOME LOCALAPPDATA")
                || (include_locale && flag_in(kb, "LC_ALL LC_MESSAGES LC_CTYPE LANG LANGUAGE"));
            keep.then(|| (kb.to_vec(), v))
        })
        .collect();
    vars.sort_unstable();
    for (k, v) in vars {
        for s in [k.as_slice(), b"=", v.as_encoded_bytes(), b"\0"] {
            rk.extend_from_slice(s);
        }
    }
    let xdg = env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    let user_cfg = xdg.or_else(|| user_home_dir().map(|d| d.join(".config"))).unwrap_or_default();
    let (cd, gd) = (&repo.common_git_dir, &repo.git_dir);
    for p in [
        cd.join("info/attributes"),
        cd.join("info/grafts"),
        gd.join("info/attributes"),
        wt_root.join(".gitattributes"),
        wt_root.join(".mailmap"),
        user_cfg.join("git/attributes"),
    ] {
        push_meta_stamp(rk, &p);
    }
    repo.for_each_nested_gitattributes_bounded(|np| {
        rk.extend_from_slice(np.as_os_str().as_encoded_bytes());
        rk.push(0);
        push_meta_stamp(rk, np);
    });
    for sp in repo.system_attributes_paths() {
        push_meta_stamp(rk, sp);
    }
    if let Some(af) = &repo.cfg.attributes_file {
        push_meta_stamp(rk, &if af.is_absolute() { af.clone() } else { wt_root.join(af) });
    }
    if let Some(mf) = &repo.cfg.mailmap_file {
        if mf.is_absolute() {
            push_meta_stamp(rk, mf);
        } else {
            push_meta_stamp(rk, &wt_root.join(mf));
            if wt_root != repo.work_base.as_path() {
                push_meta_stamp(rk, &repo.work_base.join(mf));
            }
        }
    }
    rk.extend_from_slice(&(odb::count_usable_object_dirs(cd) as u64).to_le_bytes());
}

fn append_normalized_setup_args(rk: &mut Vec<u8>, args: &[OsString], flags_only: bool, sep: u8) {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        let b = a.as_encoded_bytes();
        if flag_in(b, "-S -G -n --max-count --skip --grep --author --committer") {
            let _ = iter.next();
            rk.extend_from_slice(b);
        } else if b.starts_with(b"-S") || b.starts_with(b"-G") {
            rk.extend_from_slice(&b[..2]);
        } else if has_any_prefix(b, "--max-count= --skip= --grep= --author= --committer=") {
            rk.extend_from_slice(&b[..=b.iter().position(|&c| c == b'=').unwrap()]);
        } else if b.strip_prefix(b"-n").is_some_and(|d| is_ascii_digits_bounded(d, 32))
            || (b.len() > 1 && b[0] == b'-' && b[1..].iter().all(u8::is_ascii_digit))
        {
            rk.extend_from_slice(b"-n");
        } else if !flags_only || b.starts_with(b"-") {
            rk.extend_from_slice(b);
        } else {
            continue;
        }
        rk.push(sep);
    }
}

type SlotKey = (PathBuf, [u8; 32], u64);

fn cache_slot(n: &str, e: LogEnv<'_>, loc: bool, ex: impl FnOnce(&mut Vec<u8>)) -> Option<SlotKey> {
    let table = cache_root_dir()?.join(n);
    let secret = cache_secret_for_file(&table)?;
    let mut rk = Vec::with_capacity(512);
    append_setup_key_prefix(&mut rk, e, loc);
    append_normalized_setup_args(&mut rk, &e.plan.render_args, false, 0xff);
    ex(&mut rk);
    Some((table, secret, keyed_fast_hash64(&secret, &rk) | 1))
}

fn run_whole_repo_stdin_probe(git_bin: &Path, plan: &LogPlan, oids: &[Oid20]) -> Option<Output> {
    let mut whole_repo = plan.clone();
    whole_repo.pathspecs.clear();
    let mut child =
        spawn_piped_git(git_bin, false, &build_render_argv(&whole_repo, false, 0)).ok()?;
    let sin_bytes = serialize_oids_hex_lines(oids);
    let sin = child.stdin.take();
    std::thread::scope(|s| {
        if let Some(mut sin) = sin
            && std::thread::Builder::new()
                .spawn_scoped(s, move || {
                    let _ = sin.write_all(&sin_bytes);
                })
                .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        child.wait_with_output().ok()
    })
}

fn run_rename_warn_probe(git_bin: &Path, plan: &LogPlan, oids: &[Oid20]) -> Option<Output> {
    let probe_tok = format!("__zgit_rnw_{}_{:x}__", "probe", 0x9f8e_7d6c_5b4a_3210u64);
    let mut probe_plan = plan.clone();
    let mut i = 0usize;
    while i < probe_plan.render_args.len() {
        let b = probe_plan.render_args[i].as_encoded_bytes();
        if matches!(b, b"-S" | b"-G") && i + 1 < probe_plan.render_args.len() {
            probe_plan.render_args[i + 1] = OsString::from(&probe_tok);
            i += 2;
            continue;
        } else if b.starts_with(b"-S") && b.len() > 2 {
            probe_plan.render_args[i] = OsString::from(format!("-S{probe_tok}"));
        } else if b.starts_with(b"-G") && b.len() > 2 {
            probe_plan.render_args[i] = OsString::from(format!("-G{probe_tok}"));
        }
        i += 1;
    }
    run_whole_repo_stdin_probe(git_bin, &probe_plan, oids)
}

fn write_cache_slot(table: &Path, at: u64, bytes: &[u8]) {
    if table.parent().is_some_and(|d| create_private_dir_all(d).is_ok())
        && let Ok(f) = open_private_rw(table, false)
    {
        let _ = write_all_at_file(&f, bytes, at);
    }
}

fn lookup_or_populate_rename_warns(e: LogEnv<'_>, warn_oids: &[Oid20]) -> Option<Vec<u8>> {
    const SLOT_BYTES: usize = 1024;
    const MAX_WARN_LEN: usize = SLOT_BYTES - 18;
    if warn_oids.is_empty() || warn_oids.len() > 4096 {
        return None;
    }
    let (table, secret, key) = cache_slot("rename-warns", e, true, |rk| {
        rk.extend_from_slice(&(warn_oids.len() as u32).to_le_bytes());
        warn_oids.iter().for_each(|oid| rk.extend_from_slice(oid));
    })?;
    let slot_idx = ((key >> 1) % 256) as u8;
    let at = u64::from(slot_idx) * (SLOT_BYTES as u64);
    let slot_mac = |k: u64, msg: &[u8]| -> u64 {
        let mut t = [0u8; 18];
        t[0..8].copy_from_slice(&k.to_le_bytes());
        t[8..10].copy_from_slice(&(msg.len() as u16).to_le_bytes());
        t[10..18].copy_from_slice(&keyed_fast_hash64(&secret, msg).to_le_bytes());
        siphash24_keyed(&secret, &t)
    };
    let read_cached = || -> Option<Vec<u8>> {
        let mut slot = [0u8; SLOT_BYTES];
        let f = open_private_ro(&table)?;
        read_exact_at_file(&f, &mut slot, at).ok()?;
        (le_u64(&slot, 0) == key).then_some(())?;
        let len = le_u16(&slot, 16) as usize;
        (len <= MAX_WARN_LEN && slot_mac(key, &slot[18..18 + len]) == le_u64(&slot, 8))
            .then(|| slot[18..18 + len].to_vec())
    };
    if let Some(hit) = read_cached() {
        return Some(hit);
    }
    // Coalesce concurrent cold swarm probes on 16 lock stripes (`singleflight/rnw_<X>.lock`).
    let sf_dir = table.parent()?.join("singleflight");
    create_private_dir_all(&sf_dir).ok()?;
    let lf =
        open_private_rw(&sf_dir.join(format!("rnw_{:01x}.lock", slot_idx & 0x0f)), false).ok()?;
    if !crate::sys::try_lock_bounded(&lf, std::time::Duration::from_secs(10)) {
        return read_cached();
    }
    if let Some(hit) = read_cached() {
        return Some(hit);
    }
    let out = run_rename_warn_probe(e.git_bin, e.plan, warn_oids)?;
    if !out.status.success() || !out.stdout.is_empty() || out.stderr.len() > MAX_WARN_LEN {
        return None;
    }
    let mut ns = [0u8; SLOT_BYTES];
    ns[0..8].copy_from_slice(&key.to_le_bytes());
    ns[8..16].copy_from_slice(&slot_mac(key, &out.stderr).to_le_bytes());
    ns[16..18].copy_from_slice(&(out.stderr.len() as u16).to_le_bytes());
    ns[18..18 + out.stderr.len()].copy_from_slice(&out.stderr);
    write_cache_slot(&table, at, &ns);
    drop(lf);
    Some(out.stderr)
}

fn git_accepts_setup_silently(e: LogEnv<'_>, probe_oid: Option<&Oid20>) -> bool {
    let Some((table, _, key)) = cache_slot("quiet-setups", e, false, |rk| {
        append_normalized_setup_args(rk, &e.plan.walk_args, true, 0xfe);
    }) else {
        return false;
    };
    let (at, mut seen) = (((key >> 1) % 4096) * 8, [0u8; 8]);
    if let Some(f) = open_private_ro(&table)
        && read_exact_at_file(&f, &mut seen, at).is_ok()
        && u64::from_le_bytes(seen) == key
    {
        return true;
    }
    let Some(p) = probe_oid else { return false };
    let silent = run_whole_repo_stdin_probe(e.git_bin, e.plan, &[*p])
        .is_some_and(|o| o.status.success() && o.stderr.is_empty());
    if silent {
        write_cache_slot(&table, at, &key.to_le_bytes());
    }
    silent
}

pub(super) fn strip_meta_walk_args(walk_args: &[OsString], strip_skip: bool) -> Vec<OsString> {
    const TWO_TOK: &str =
        "--grep --author --committer --since --after --until --before --max-age --min-age";
    const ONE_TOK: &str = "-i --regexp-ignore-case --all-match --invert-grep -F --fixed-strings \
        -E --extended-regexp -P --perl-regexp --basic-regexp --mailmap --no-mailmap --use-mailmap \
        --no-use-mailmap --no-notes --merges --follow --count";
    const EQ_PFX: &str =
        "--grep= --author= --committer= --since= --after= --until= --before= --max-age= --min-age=";

    let (mut out, mut i) = (Vec::with_capacity(walk_args.len()), 0usize);
    while i < walk_args.len() {
        let b = walk_args[i].as_encoded_bytes();
        if flag_in(b, TWO_TOK) || (strip_skip && b == b"--skip") {
            i += 2;
        } else if flag_in(b, ONE_TOK)
            || has_any_prefix(b, EQ_PFX)
            || (strip_skip && b.starts_with(b"--skip="))
        {
            i += 1;
        } else {
            out.push(walk_args[i].clone());
            i += 1;
        }
    }
    out
}

fn can_skip_zero_hit_probe(e: LogEnv<'_>, verified_ps: bool, verified_revs: bool) -> bool {
    const ALLOWED_RENDER: &str = "--pickaxe-regex --pickaxe-all -i --regexp-ignore-case -F --fixed-strings \
        -E --extended-regexp --basic-regexp --all-match --invert-grep --no-merges --merges --first-parent \
        --no-notes --no-mailmap --no-use-mailmap --mailmap --use-mailmap --oneline -p -u --patch -s \
        --no-patch --stat --numstat --shortstat --raw --summary --compact-summary --name-only --name-status \
        --no-renames -M -C --find-renames --find-copies --find-copies-harder --no-color --color --no-decorate \
        --decorate --abbrev-commit --no-abbrev-commit --full-index -z -a --text --full-diff -R -D \
        --irreversible-delete --patience --minimal --histogram";
    let (p, repo) = (e.plan, e.repo);
    let bad_env = !repo.is_trusted_same_owner_worktree()
        || (repo.cfg.config_merge_diff && !p.explicit_no_diff_merges)
        || any_git_trace_enabled();
    let bad_opt = p.has_ignore_diff_flags
        || p.has_since_bound
        || p.has_until_bound
        || p.uses_custom_pretty_alias
        || !global_args_safe_for_quiet_setup(&p.global_args);
    let bad_ps = (!p.pathspecs.is_empty() && (!p.had_dashdash || !verified_ps))
        || p.pathspecs.iter().any(|s| s.is_empty() || s.as_encoded_bytes().starts_with(b":"));
    if bad_env
        || bad_opt
        || bad_ps
        || (p.has_pickaxe && (p.needle.is_empty() || p.needle.contains(&0)))
    {
        return false;
    }
    let (mut has_no, mut has_ns, mut i) = (false, false, 0usize);
    while i < p.render_args.len() {
        let b = p.render_args[i].as_encoded_bytes();
        if flag_in(b, "-S -G --grep --author --committer --diff-filter") {
            i += 2;
            continue;
        }
        let ctx_ok = b
            .strip_prefix(b"-U")
            .or_else(|| b.strip_prefix(b"--unified="))
            .or_else(|| b.strip_prefix(b"--inter-hunk-context="));
        let fmt_ok = b.strip_prefix(b"--format=").or_else(|| b.strip_prefix(b"--pretty="));
        if ((b.starts_with(b"-S") || b.starts_with(b"-G")) && b.len() > 2)
            || has_any_prefix(b, "--grep= --author= --committer= --diff-filter=")
            || flag_in(b, ALLOWED_RENDER)
            || ctx_ok.is_some_and(|d| is_ascii_digits_bounded(d, 6))
            || fmt_ok.is_some_and(|f| cli::is_known_safe_pretty_name(f) || f.contains(&b'%'))
        {
            has_no |= b == b"--name-only";
            has_ns |= b == b"--name-status";
            i += 1;
        } else {
            return false;
        }
    }
    if has_no && has_ns {
        return false;
    }
    let strip_skip = p.in_memory_skip() > 0 || p.skip_count == Some(0);
    if !verified_revs
        && !strip_meta_walk_args(&p.walk_args, strip_skip)
            .iter()
            .all(|a| flag_in(a.as_encoded_bytes(), "HEAD --reverse --first-parent --no-merges"))
    {
        return false;
    }
    if p.has_pickaxe
        && p.pickaxe_kind.is_regex()
        && ((!p.needle.is_ascii() && p.needle.contains(&b'['))
            || !is_valid_posix_ere(&p.needle, p.ignore_case))
    {
        return false;
    }
    let eff_mode = p.effective_grep_mode(&repo.cfg);
    if eff_mode == 4 || !p.has_meta_patterns() {
        return eff_mode != 4 || !p.has_meta_patterns();
    }
    let (is_fixed, is_ext, ic) =
        (eff_mode == 3, eff_mode == 2, p.ignore_case || (p.is_log() && repo.cfg.grep_icase));
    p.grep_patterns.iter().chain(&p.author_patterns).chain(&p.committer_patterns).all(|pat| {
        !pat.contains(&0)
            && !(is_fixed && pat.windows(2).any(|w| w == b"\\E"))
            && (is_fixed
                || pat.is_empty()
                || (!pat.contains(&b'\n')
                    && (pat.is_ascii() || !pat.contains(&b'['))
                    && is_valid_posix_regex(pat, is_ext, ic)))
    })
}

fn check_silent_zero_hit(e: LogEnv<'_>, probe: Option<&Oid20>, vf: [bool; 3]) -> Option<bool> {
    ((vf[0] || vf[1] || vf[2]) && can_skip_zero_hit_probe(e, vf[1], vf[2]))
        .then(|| git_accepts_setup_silently(e, probe.or(Some(&e.head_oid))))
}

pub(super) fn split_warns(e: LogEnv<'_>, wo: &mut WalkOutcome, fl: [bool; 3]) -> Result<(), i32> {
    let (p, [dash_c, v_ps, v_revs]) = (e.plan, fl);
    let plain = p.is_log() && p.has_pickaxe && !p.reverse && p.max_count.is_none();
    let unlim = p.in_memory_skip() == 0 && p.skip_count.is_none() && p.pathspecs.is_empty();
    let clean = !p.has_active_diff_filter() && !p.has_meta_patterns() && !dash_c;
    let env_ok = global_args_safe_for_quiet_setup(&p.global_args) && !any_git_trace_enabled();
    if wo.warn_only_oids.is_empty()
        || !plain
        || !unlim
        || !clean
        || !env_ok
        || std::io::stdout().is_terminal()
    {
        return Ok(());
    }
    let mut wi = 0usize;
    let real_cands: Vec<Oid20> = wo
        .candidates
        .iter()
        .copied()
        .filter(|&c| {
            let hit = wi < wo.warn_only_oids.len() && c == wo.warn_only_oids[wi];
            wi += usize::from(hit);
            !hit
        })
        .collect();
    if !real_cands.is_empty() && guard::stdout_and_stderr_share_target() {
        return Ok(());
    }
    let probe_oids = if wo.all_rename_warn_oids.is_empty() {
        &wo.warn_only_oids
    } else {
        &wo.all_rename_warn_oids
    };
    let Some(wb) = lookup_or_populate_rename_warns(e, probe_oids) else { return Ok(()) };
    if real_cands.is_empty() {
        let vf = [wo.walk_had_commits, v_ps, v_revs];
        if check_silent_zero_hit(e, wo.fallback_probe_oid.as_ref(), vf) == Some(true) {
            emit_stderr_warn(&wb);
            tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
            report_executed_route("accelerated-log");
            return Err(0);
        }
        return Ok(());
    }
    wo.cand_words = wo.cand_words.min(real_cands.len().saturating_mul(256));
    wo.candidates = real_cands;
    wo.split_warn = Some(wb);
    Ok(())
}

pub(super) fn try_rev_list_count(e: LogEnv<'_>, has_fp: bool) -> Option<i32> {
    const OK_R: &str = "--count --left-right --no-merges --merges --first-parent";
    let (p, repo) = (e.plan, e.repo);
    let r_ok = p.render_args.iter().all(|a| flag_in(a.as_encoded_bytes(), OK_R));
    let lr_bad = p.is_rev_list_left_right() && (p.skip_count.is_some() || p.max_count.is_some());
    let flt_bad = p.has_meta_patterns()
        || p.has_active_diff_filter()
        || p.has_since_bound
        || p.has_until_bound;
    let env_ok =
        repo.is_trusted_same_owner_worktree() && global_args_safe_for_quiet_setup(&p.global_args);
    let misc_bad = any_git_trace_enabled()
        || p.uses_custom_pretty_alias
        || !p.pathspecs.is_empty()
        || repo.has_ambiguous_head_ref();
    if !env_ok || !r_ok || lr_bad || flt_bad || misc_bad || repo.has_warn_worktree_gitattributes() {
        return None;
    }
    let from_graph = |quick| crate::plumbing::try_accel_rev_list_count(repo, p, has_fp, quick);
    // A commit-graph answers without mapping a `.zgidx` that can run to hundreds of megabytes.
    let graph_first = !p.no_merges
        && !p.only_merges
        && odb::CommitGraphPainter::graph_file_exists(&repo.common_git_dir);
    if graph_first && let Some(code) = from_graph(true) {
        return Some(code);
    }
    // First-parent walks were not cut short above, so asking again would change nothing.
    let without_zgidx = || if graph_first && has_fp { None } else { from_graph(false) };
    if p.is_rev_list_left_right() && has_fp {
        // The `.zgidx` walks cannot split sides along first parents.
        return without_zgidx();
    }
    let (pending_base, extra_tips, count_mapped) = if p.is_plain_head_walk {
        let warm = repo.open_warm_index().map(|m| (None, 0usize, m));
        let pend = || {
            open_pending_head_window(repo, &e.head_oid)
                .map(|(t, b, m)| (Some(b), if p.only_merges { 0 } else { t.len() }, m))
        };
        warm.or_else(pend).map_or((None, 0, None), |(b, ex, m)| (b, ex, Some(m)))
    } else {
        (None, 0usize, repo.open_any_valid_index(e.git_bin))
    };
    let Some(m) = count_mapped else {
        index::maybe_spawn_background_autowarm(e.git_bin, repo);
        return without_zgidx();
    };
    let qp = QueryPolicy {
        exclude_merges: p.no_merges,
        only_merges: p.only_merges,
        ..Default::default()
    };
    let m = m.with_query_policy(qp);
    if (m.repo_flags & index::REPO_FLAG_WARN_GITATTR) != 0 {
        return None;
    }
    let (ht, gw) = (pending_base.unwrap_or(e.head_oid), strip_meta_walk_args(&p.walk_args, true));
    let zgidx_line = if p.is_rev_list_left_right() {
        m.count_cached_head_walk(repo, &ht)
            .filter(|_| p.is_plain_head_walk)
            .map(|n| (0usize, n.saturating_add(extra_tips)))
            .or_else(|| {
                (!p.is_plain_head_walk)
                    .then(|| m.count_left_right_graph_walk(repo, &gw, p.had_dashdash))
                    .flatten()
            })
            .map(|lr| format!("{}\t{}\n", lr.0, lr.1))
    } else {
        let counted = if p.is_plain_head_walk {
            m.count_cached_head_walk(repo, &ht).map(|n| n.saturating_add(extra_tips))
        } else {
            m.count_graph_walk(repo, &gw, p.had_dashdash).or_else(|| {
                let is_fp = gw.len() == 2 && gw[0] == "--first-parent" && gw[1] == "HEAD";
                let (tips, b_oid, bm) =
                    is_fp.then(|| open_pending_head_window(repo, &e.head_oid)).flatten()?;
                let bgw =
                    [OsString::from("--first-parent"), OsString::from(hex_oid(&b_oid).as_str())];
                let ex = if p.only_merges { 0 } else { tips.len() };
                bm.with_query_policy(qp)
                    .count_graph_walk(repo, &bgw, p.had_dashdash)
                    .map(|n| n.saturating_add(ex))
            })
        };
        counted.map(|c| {
            let after_skip = c.saturating_sub(p.skip_count.unwrap_or(0));
            format!("{}\n", p.max_count.map_or(after_skip, |n| after_skip.min(n)))
        })
    };
    let Some(out_line) = zgidx_line else {
        return without_zgidx();
    };
    let code = emit_accel_raw_or_fallback(out_line.as_bytes())?;
    std::mem::forget(m);
    Some(code)
}

pub(super) fn render_tail(e: LogEnv<'_>, wo: &WalkOutcome, vf: [bool; 3], skip: usize) -> i32 {
    let (plan, cands, had_c, probe) =
        (e.plan, wo.candidates.as_slice(), wo.walk_had_commits, wo.fallback_probe_oid);
    let ps_ok = plan.pathspecs.is_empty() || (plan.had_dashdash && vf[2]);
    let run_fb = |argv: &[OsString], sin: Option<&[u8]>| {
        run_git_supervised_with_fallback(e.git_bin, argv, sin, Some(e.raw_args))
    };
    let pass = || run_git_supervised(e.git_bin, e.raw_args, None);
    if cands.is_empty() {
        if !plan.is_log() {
            let z = build_zero_walk_validation_argv(plan, &e.head_oid);
            return if (had_c || vf[0] || vf[1]) && ps_ok { run_fb(&z, Some(b"")) } else { pass() };
        }
        match check_silent_zero_hit(e, probe.as_ref(), [had_c, vf[0], vf[1]]) {
            Some(true) if !std::io::stdout().is_terminal() => {
                tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
                return 0;
            }
            Some(true) if had_c && ps_ok => {
                tools::set_recorded_route_kind(stats::ROUTE_ZERO_HIT_FAST);
                return run_fb(&build_zero_walk_validation_argv(plan, &e.head_oid), None);
            }
            Some(false) if !plan.pathspecs.is_empty() => return pass(),
            _ => {}
        }
        if had_c
            && plan.has_pickaxe
            && !plan.has_active_diff_filter()
            && ps_ok
            && let Some(p_oid) = probe
        {
            let had_skip = usize::from(!wo.stage1_walk_ran && plan.in_memory_skip() > 0);
            return run_fb(&build_single_oid_render_argv(plan, &p_oid, had_skip), None);
        }
        return if !had_c || !plan.pathspecs.is_empty() || std::io::stdout().is_terminal() {
            pass()
        } else {
            run_fb(&build_zero_walk_validation_argv(plan, &e.head_oid), Some(b""))
        };
    }
    if plan.is_shortlog() {
        return run_fb(&build_shortlog_render_argv(plan, cands, skip), Some(b""));
    }
    let argv = build_render_argv(plan, false, skip);
    if wo.any_real_rename_heavy
        && let Some(b) = wo.split_warn.as_deref()
    {
        return render_with_merged_warn(e.git_bin, &argv, cands, b, e.raw_args);
    }
    let rc = run_fb(&argv, Some(&serialize_oids_hex_lines(cands)));
    if rc == 0
        && let Some(b) = wo.split_warn.as_deref()
    {
        emit_stderr_warn(b);
    }
    rc
}
