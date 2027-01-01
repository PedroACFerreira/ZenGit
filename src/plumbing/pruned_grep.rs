//! `ZGITIDX1` first-parent chain jump rewrites (`blame`, `log -L`) and multi-revision
//! snapshot Bloom pruning (`git grep`).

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
    index::{self, PathSet},
    needle::{NeedlePlan, compile_snapshot_grep_pattern, disjunct_needle_plans},
    odb::hex_oid,
    stats,
};

use super::{
    ReadonlySplit, finish_accel_code, flag_in, has_any_prefix, open_index_or_autowarm,
    resolve_fp_jump_revs, rev_may_name_a_file, split_at_dashdash, verify_clean_wt_file,
    verify_start_regular_file,
};

fn run_zero_hit_val(mut cmd: Command, expect_code: i32, check_empty_out: bool) -> Option<i32> {
    let out =
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output().ok()?;
    if out.status.code() == Some(expect_code)
        && out.stderr.is_empty()
        && (!check_empty_out || out.stdout.is_empty())
    {
        return finish_accel_code(stats::ROUTE_ZERO_HIT_FAST, expect_code);
    }
    reset_sigpipe_default();
    crate::guard::restore_file_size_signal();
    let _ = std::io::stderr().write_all(&out.stderr);
    let _ = std::io::stdout().write_all(&out.stdout);
    Some(out.status.code().unwrap_or(128))
}

pub(super) fn try_accel_blame(bin: &Path, raw: &[OsString], sp: &ReadonlySplit<'_>) -> Option<i32> {
    const SAFE_BLAME: &str = "-b -c -e --show-email -f --show-name -l -n --show-number -p \
        --porcelain --line-porcelain --incremental -s -t -u -w --root --abbrev --no-abbrev \
        --score-debug --color-lines --color-by-age --progress --no-progress";
    if sp.saw_dash_c {
        return None;
    }
    let (opt_end, file_arg, saw_dd) =
        match sp.rest.iter().position(|a| a.as_encoded_bytes() == b"--") {
            Some(dd_pos) => {
                let post_dd = &sp.rest[dd_pos + 1..];
                (post_dd.len() == 1).then_some((dd_pos, &post_dd[0], true))?
            }
            None => {
                let last_idx = sp.rest.len().checked_sub(1)?;
                let last_b = sp.rest[last_idx].as_encoded_bytes();
                (!last_b.is_empty() && !last_b.starts_with(b"-") && !last_b.starts_with(b":"))
                    .then_some((last_idx, &sp.rest[last_idx], false))?
            }
        };
    let (mut rev_rel_idx, mut i) = (None, 0usize);
    while i < opt_end {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"-L" {
            (i + 1 < opt_end).then_some(())?;
            i += 2;
        } else if !b.starts_with(b"-") {
            (saw_dd && rev_rel_idx.is_none() && !b.windows(2).any(|w| w == b"..")).then_some(())?;
            rev_rel_idx = Some(i);
            i += 1;
        } else if flag_in(b, SAFE_BLAME)
            || (b.starts_with(b"-L") && b.len() > 2)
            || has_any_prefix(b, "-M -C")
            || b.strip_prefix(b"--abbrev=")
                .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit))
        {
            i += 1;
        } else {
            return None;
        }
    }
    let repo = sp.resolve_trusted_repo(bin)?;
    if repo.cfg.passthrough_only || repo.cfg.index_off || repo.has_ambiguous_head_ref() {
        return None;
    }
    let ps = PathSet::compile_raw(&sp.global_args, std::slice::from_ref(file_arg), &repo)?;
    let exact = ps.exact_repo_paths().filter(|e| e.len() == 1 && !e[0].1)?;
    let mapped = open_index_or_autowarm(bin, &repo)?;
    let Some(jumped_hex) = (|| -> Option<OsString> {
        let start_cid = match rev_rel_idx {
            Some(ri) => {
                let cid = mapped.resolve_rev_cid(
                    &repo,
                    std::str::from_utf8(sp.rest[ri].as_encoded_bytes()).ok()?,
                )?;
                verify_start_regular_file(&repo, &mapped, cid, &exact[0].0).then_some(cid)?
            }
            None => {
                let h = repo.head_oid.filter(|o| repo.object_exists_in_odb(o))?;
                let cid = mapped.lookup_oid(&h)?;
                let ref_check = (!saw_dd)
                    .then(|| std::str::from_utf8(file_arg.as_encoded_bytes()).ok())
                    .flatten();
                if !saw_dd && ref_check.is_none() {
                    return None;
                }
                verify_clean_wt_file(&repo, &mapped, cid, &exact[0].0, ref_check).then_some(cid)?
            }
        };
        let jumped_cid =
            mapped.jump_untouched_p0_chain(start_cid, None, &ps).filter(|&jc| jc != start_cid)?;
        let jumped_oid = mapped.checked_oid_at(jumped_cid)?;
        (!mapped.has_corrupt_block()).then(|| OsString::from(hex_oid(&jumped_oid).as_str()))
    })() else {
        if mapped.has_corrupt_block() {
            index::maybe_spawn_background_autowarm(bin, &repo);
        }
        return None;
    };
    let rewritten = match rev_rel_idx {
        Some(ri) => {
            let mut rw = raw.to_vec();
            rw[sp.sub_idx + 1 + ri] = jumped_hex;
            rw
        }
        None => {
            let mut rw = Vec::with_capacity(raw.len() + 2);
            let insert_at = sp.sub_idx + 1 + opt_end;
            rw.extend_from_slice(&raw[..insert_at]);
            rw.push(jumped_hex);
            if !saw_dd {
                rw.push(OsString::from("--"));
            }
            rw.extend_from_slice(&raw[insert_at..]);
            rw
        }
    };
    let _ = finish_accel_code(stats::ROUTE_ACCEL_LOG, 0);
    Some(run_git_supervised_with_fallback(bin, &rewritten, None, Some(raw)))
}

fn parse_dash_l_file_part(spec: &[u8]) -> Option<&[u8]> {
    let spec = spec.strip_prefix(b"^").filter(|s| s.starts_with(b":")).unwrap_or(spec);
    if spec.first()? == &b':' {
        // `:<funcname>:<file>`
        let mut esc = false;
        for (i, &c) in spec[1..].iter().enumerate() {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b':' {
                return Some(&spec[2 + i..]).filter(|f| !f.is_empty());
            }
        }
        return None;
    }
    // `<start>[,<end>]:<file>` where `<start>` / `<end>` may be `/regex/` containing `:`.
    let mut pos = 0usize;
    for part in 0..2 {
        if part == 1 {
            if spec.get(pos) == Some(&b',') {
                pos += 1;
            } else {
                break;
            }
        }
        if spec.get(pos..pos + 2) == Some(b"^/") {
            pos += 1;
        }
        if spec.get(pos) == Some(&b'/') {
            pos += 1;
            let (mut esc, mut closed) = (false, false);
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
            closed.then_some(())?;
        }
        while pos < spec.len() && !matches!(spec[pos], b',' | b':') {
            pos += 1;
        }
    }
    (spec.get(pos) == Some(&b':')).then(|| &spec[pos + 1..]).filter(|f| !f.is_empty())
}

pub(super) fn try_accel_log_line_range(
    bin: &Path,
    raw: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    const SAFE_L: &str = "-s --no-patch -p -u --patch --oneline --pretty --abbrev --no-abbrev \
        --color --no-color --decorate --no-decorate";
    if sp.saw_dash_c {
        return None;
    }
    let is_digits = |d: &[u8]| !d.is_empty() && d.iter().all(u8::is_ascii_digit);
    let (mut l_spec, mut rev_rel_idx, mut saw_dashdash, mut i) = (None, None, false, 0usize);
    while i < sp.rest.len() {
        let b = sp.rest[i].as_encoded_bytes();
        if b == b"--" {
            (i + 1 == sp.rest.len()).then_some(())?;
            saw_dashdash = true;
            break;
        }
        if b == b"-L" || (b.starts_with(b"-L") && b.len() > 2) {
            l_spec.is_none().then_some(())?;
            l_spec = Some(if b == b"-L" {
                sp.rest.get(i + 1)?.clone()
            } else {
                cli::slice_os(&sp.rest[i], 2)
            });
            i += if b == b"-L" { 2 } else { 1 };
        } else if matches!(b, b"-n" | b"--max-count") {
            is_digits(sp.rest.get(i + 1)?.as_encoded_bytes()).then_some(())?;
            i += 2;
        } else if !b.starts_with(b"-") {
            rev_rel_idx.replace(i).is_none().then_some(())?;
            i += 1;
        } else if flag_in(b, SAFE_L)
            || is_digits(&b[1..])
            || b.strip_prefix(b"-n")
                .or_else(|| b.strip_prefix(b"--max-count="))
                .or_else(|| b.strip_prefix(b"-U"))
                .or_else(|| b.strip_prefix(b"--unified="))
                .or_else(|| b.strip_prefix(b"--abbrev="))
                .is_some_and(is_digits)
            || b.strip_prefix(b"--format=")
                .or_else(|| b.strip_prefix(b"--pretty="))
                .is_some_and(|fmt| !cli::scan_format_placeholders(fmt).1)
            || has_any_prefix(b, "--date= --color=")
        {
            i += 1;
        } else {
            return None;
        }
    }
    let file_os = OsString::from(
        std::str::from_utf8(parse_dash_l_file_part(l_spec?.as_encoded_bytes())?).ok()?,
    );

    let repo = sp.resolve_trusted_repo(bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.cfg.has_unsafe_pretty
        || repo.has_ambiguous_head_ref()
    {
        return None;
    }
    let ps = PathSet::compile_raw(&sp.global_args, std::slice::from_ref(&file_os), &repo)?;
    let exact = ps.exact_repo_paths().filter(|e| e.len() == 1 && !e[0].1)?;
    let mapped = open_index_or_autowarm(bin, &repo)?;
    let rev_str = match rev_rel_idx {
        None => None,
        Some(ri) if !saw_dashdash && rev_may_name_a_file(&repo.work_base, &sp.rest[ri]) => {
            return None;
        }
        Some(ri) => Some(std::str::from_utf8(sp.rest[ri].as_encoded_bytes()).ok()?),
    };
    let out = (|| -> Option<i32> {
        let (stop_cid, start_cid, base_prefix) = resolve_fp_jump_revs(&mapped, &repo, rev_str)?;
        if !verify_start_regular_file(&repo, &mapped, start_cid, &exact[0].0) {
            return None;
        }
        let (jumped_cid, hit_stop_anc) =
            mapped.jump_untouched_p0_chain_no_merges(start_cid, stop_cid, &ps)?;
        if hit_stop_anc {
            (!std::io::stdout().is_terminal()).then_some(())?;
            let start_oid = mapped.checked_oid_at(start_cid)?;
            if mapped.has_corrupt_block() {
                return None;
            }
            let start_hex = hex_oid(&start_oid);
            let mut val_cmd = Command::new(bin);
            scrub_internal_zgit_env(&mut val_cmd);
            val_cmd.env("GIT_TERMINAL_PROMPT", "0").args(&sp.global_args).arg("log");
            for (idx, a) in sp.rest.iter().enumerate() {
                if Some(idx) != rev_rel_idx && a.as_encoded_bytes() != b"--" {
                    val_cmd.arg(a);
                }
            }
            val_cmd.args(["--max-count=0", start_hex.as_str()]);
            return run_zero_hit_val(val_cmd, 0, false);
        }
        if jumped_cid == start_cid {
            return None;
        }
        let j_oid = mapped.checked_oid_at(jumped_cid)?;
        if mapped.has_corrupt_block() {
            return None;
        }
        let j_hex = hex_oid(&j_oid);
        let new_rev = base_prefix.map_or_else(
            || OsString::from(j_hex.as_str()),
            |l| OsString::from(format!("{l}..{j_hex}")),
        );
        let mut rewritten = raw.to_vec();
        match rev_rel_idx {
            Some(ri) => rewritten[sp.sub_idx + 1 + ri] = new_rev,
            None => {
                match rewritten[sp.sub_idx + 1..].iter().position(|a| a.as_encoded_bytes() == b"--")
                {
                    Some(p) => rewritten.insert(sp.sub_idx + 1 + p, new_rev),
                    None => rewritten.push(new_rev),
                }
            }
        }
        let _ = finish_accel_code(stats::ROUTE_ACCEL_LOG, 0);
        Some(run_git_supervised_with_fallback(bin, &rewritten, None, Some(raw)))
    })();
    if out.is_none() && mapped.has_corrupt_block() {
        index::maybe_spawn_background_autowarm(bin, &repo);
    }
    out
}

pub(super) fn try_accel_git_grep(
    bin: &Path,
    raw: &[OsString],
    sp: &ReadonlySplit<'_>,
) -> Option<i32> {
    const UNSUP_GREP: &str = "-v --invert-match -L --files-without-match --name-status --cached \
        --index --untracked --no-index --exclude-standard --recurse-submodules \
        --and --or --not -f -O --open-files-in-pager";
    const SAFE_GREP: &str = "-w --word-regexp -n --line-number -l --files-with-matches --name-only \
        -c --count -h -H -I -q --quiet --heading --break --full-name -z --null --column --color --no-color";

    if sp.saw_dash_c || env::var_os("GIT_ATTR_SOURCE").is_some() {
        return None;
    }
    let (opt_part, post_dd, dd_pos) = split_at_dashdash(sp.rest);

    let (mut cli_mode, mut icase, mut all_match, mut explicit_no_submod) =
        (None::<u8>, false, false, false);
    let (mut explicit_pats, mut flag_and_pat_args, mut pos_rel_indices) =
        (Vec::new(), Vec::new(), Vec::new());

    let mut i = 0usize;
    while i < opt_part.len() {
        let b = opt_part[i].as_encoded_bytes();
        if !b.starts_with(b"-") {
            pos_rel_indices.push(i);
            i += 1;
            continue;
        }
        // `builtin/grep.c` uses `PARSE_OPT_STOP_AT_NON_OPTION`: flags after positional
        // arguments are fatal in stock Git and must not be reordered before the pattern.
        if !pos_rel_indices.is_empty() {
            return None;
        }
        if flag_in(b, UNSUP_GREP) || has_any_prefix(b, "-f -O --open-files-in-pager=") {
            return None;
        }
        if b == b"-e" {
            let p = opt_part.get(i + 1)?;
            explicit_pats.push(p.as_encoded_bytes().to_vec());
            flag_and_pat_args.extend([opt_part[i].clone(), p.clone()]);
            i += 2;
            continue;
        }
        if let Some(inline_p) = b.strip_prefix(b"-e").filter(|x| !x.is_empty()) {
            explicit_pats.push(inline_p.to_vec());
            flag_and_pat_args.push(opt_part[i].clone());
            i += 1;
            continue;
        }
        if flag_in(b, "-C -A -B -m --max-count --threads") {
            flag_and_pat_args.extend([opt_part[i].clone(), opt_part.get(i + 1)?.clone()]);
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
            _ if flag_in(b, SAFE_GREP)
                || has_any_prefix(b, "--color= --max-count= --threads=")
                || (b.len() > 2
                    && b"CABm".contains(&b[1])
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
    (rev_rel_indices.len() >= 2 || (rev_rel_indices.len() == 1 && post_dd.is_empty()))
        .then_some(())?;

    let repo = sp.resolve_trusted_repo(bin)?;
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || (repo.cfg.submodule_recurse && !explicit_no_submod)
        || repo.has_ambiguous_head_ref()
        || (dd_pos.is_none()
            && rev_rel_indices
                .iter()
                .any(|&ri| rev_may_name_a_file(&repo.work_base, &opt_part[ri])))
    {
        return None;
    }
    let mapped = open_index_or_autowarm(bin, &repo)?;
    if rev_rel_indices.len() == 1 && mapped.num_commits() < 1024 {
        return None;
    }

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

    let Some(keep) = (|| -> Option<Vec<bool>> {
        let rev_cids: Vec<usize> = rev_rel_indices
            .iter()
            .map(|&ri| {
                mapped.resolve_rev_cid(
                    &repo,
                    std::str::from_utf8(opt_part[ri].as_encoded_bytes()).ok()?,
                )
            })
            .collect::<Option<_>>()?;
        let ps = if post_dd.is_empty() {
            None
        } else {
            Some(PathSet::compile_raw(&sp.global_args, post_dd, &repo)?)
        };

        let keep = if all_match {
            // Under `git grep --all-match`, evaluate each indexed pattern independently and intersect surviving revisions.
            let indexed_plans: Vec<_> = explicit_pats
                .iter()
                .filter_map(|p| {
                    let (pl, inline_ic) = compile_snapshot_grep_pattern(p, eff_mode, base_icase);
                    matches!(pl, NeedlePlan::Indexed(_)).then_some((pl, base_icase || inline_ic))
                })
                .collect();
            (!indexed_plans.is_empty()).then_some(())?;
            let mut acc = vec![true; rev_cids.len()];
            for (pl, pat_ic) in &indexed_plans {
                for (a, &b) in acc.iter_mut().zip(
                    mapped
                        .filter_revs_matching_snapshot(&rev_cids, pl, ps.as_ref(), *pat_ic)?
                        .iter(),
                ) {
                    *a &= b;
                }
                if !acc.iter().any(|&k| k) {
                    break;
                }
            }
            acc
        } else {
            let mut eff_icase = base_icase;
            let needle = explicit_pats
                .iter()
                .map(|p| {
                    let (pl, inline_ic) = compile_snapshot_grep_pattern(p, eff_mode, base_icase);
                    eff_icase |= inline_ic;
                    pl
                })
                .reduce(disjunct_needle_plans)?;
            (!matches!(needle, NeedlePlan::Unindexed)).then_some(())?;
            mapped.filter_revs_matching_snapshot(&rev_cids, &needle, ps.as_ref(), eff_icase)?
        };
        (!mapped.has_corrupt_block()).then_some(keep)
    })() else {
        if mapped.has_corrupt_block() {
            index::maybe_spawn_background_autowarm(bin, &repo);
        }
        return None;
    };
    let kept_count = keep.iter().filter(|&&k| k).count();
    (kept_count < rev_rel_indices.len()).then_some(())?;

    if kept_count == 0 {
        let pathspec_env_n = [
            "GIT_GLOB_PATHSPECS",
            "GIT_NOGLOB_PATHSPECS",
            "GIT_LITERAL_PATHSPECS",
            "GIT_ICASE_PATHSPECS",
        ]
        .iter()
        .filter(|&&k| env::var_os(k).is_some())
        .count();
        if pathspec_env_n >= 2 {
            return None;
        }
        let mut val_cmd = Command::new(bin);
        scrub_internal_zgit_env(&mut val_cmd);
        val_cmd
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(&sp.global_args)
            .arg("grep")
            .args(&flag_and_pat_args)
            .arg(&opt_part[rev_rel_indices[0]])
            .args(["--", ":(exclude)*"]);
        return run_zero_hit_val(val_cmd, 1, true);
    }

    let mut drop_rel = vec![false; sp.rest.len()];
    for (&ri, &k) in rev_rel_indices.iter().zip(keep.iter()) {
        drop_rel[ri] = !k;
    }
    let mut rewritten = Vec::with_capacity(raw.len());
    rewritten.extend_from_slice(&raw[..=sp.sub_idx]);
    rewritten
        .extend(sp.rest.iter().enumerate().filter(|&(i, _)| !drop_rel[i]).map(|(_, a)| a.clone()));
    let _ = finish_accel_code(stats::ROUTE_ACCEL_LOG, 0);
    Some(if cli::is_shareable_grep(sp.rest) {
        run_empty_tree_diff_singleflight(bin, &rewritten)
    } else {
        run_git_supervised_with_fallback(bin, &rewritten, None, Some(raw))
    })
}
