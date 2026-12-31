//! Allowlist parser and date/placeholder analyzers for `git log`, `rev-list`, and `shortlog`.

use std::{
    ffi::OsString,
    io::IsTerminal as _,
    time::{SystemTime, UNIX_EPOCH},
};

use super::{ConfigFacts, config::parse_git_i32_config, has_any_prefix, has_word_prefix, in_words};
use crate::needle::PickaxeKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistorySubcmd {
    Log,
    RevList { count_only: bool, left_right: bool },
    Shortlog,
}

#[derive(Clone, Debug)]
pub struct LogPlan {
    pub subcmd_kind: HistorySubcmd,
    pub global_args: Vec<OsString>,
    pub cwd_override: Vec<OsString>,
    pub git_dir_override: Option<OsString>,
    pub cli_cfg: ConfigFacts,
    pub walk_args: Vec<OsString>,
    pub verify_diff_args: Vec<OsString>,
    pub render_args: Vec<OsString>,
    pub positional_revs: Vec<OsString>,
    pub pathspecs: Vec<OsString>,
    pub had_dashdash: bool,
    pub is_plain_head_walk: bool,
    pub is_plain_head_revs: bool,
    pub has_pickaxe: bool,
    pub has_grep: bool,
    pub needle: Vec<u8>,
    pub pickaxe_kind: PickaxeKind,
    pub grep_patterns: Vec<Vec<u8>>,
    pub author_patterns: Vec<Vec<u8>>,
    pub committer_patterns: Vec<Vec<u8>>,
    pub all_match: bool,
    pub invert_grep: bool,
    pub cli_grep_mode: Option<u8>,
    pub explicit_no_notes: bool,
    pub explicit_no_mailmap: bool,
    pub explicit_use_mailmap: bool,
    pub no_merges: bool,
    pub only_merges: bool,
    pub render_full_history: bool,
    pub diff_filter_mask: u16,
    pub has_full_diff: bool,
    pub min_commit_ts: Option<u64>,
    pub max_commit_ts: Option<u64>,
    pub has_since_bound: bool,
    pub has_until_bound: bool,
    pub skip_count: Option<usize>,
    pub ignore_case: bool,
    pub max_count: Option<usize>,
    pub reverse: bool,
    pub force_index_off: bool,
    pub cli_copy_count: u8,
    pub has_reverse_diff: bool,
    pub has_merge_diff: bool,
    pub explicit_no_diff_merges: bool,
    pub has_ignore_diff_flags: bool,
    pub explicit_no_textconv: bool,
    pub explicit_no_renames: bool,
    pub cli_rename_limit: Option<Result<i64, ()>>,
    pub uses_custom_pretty_alias: bool,
    pub format_requests_notes: bool,
    pub follow: bool,
}

impl LogPlan {
    #[inline]
    pub fn is_log(&self) -> bool {
        matches!(self.subcmd_kind, HistorySubcmd::Log)
    }
    #[inline]
    pub fn is_rev_list_count(&self) -> bool {
        matches!(self.subcmd_kind, HistorySubcmd::RevList { count_only: true, .. })
    }
    #[inline]
    pub fn is_rev_list_left_right(&self) -> bool {
        matches!(self.subcmd_kind, HistorySubcmd::RevList { left_right: true, .. })
    }
    #[inline]
    pub fn is_shortlog(&self) -> bool {
        matches!(self.subcmd_kind, HistorySubcmd::Shortlog)
    }
    #[inline]
    pub(crate) fn effective_grep_mode(&self, repo_cfg: &ConfigFacts) -> u8 {
        let cfg_ty =
            self.is_log().then_some(repo_cfg.grep_pattern_type.filter(|&m| m != 0)).flatten();
        let def = if self.is_log() && repo_cfg.grep_extended { 2 } else { 0 };
        self.cli_grep_mode.or(cfg_ty).unwrap_or(def)
    }
    #[inline]
    pub fn subcmd_name(&self) -> &'static str {
        match self.subcmd_kind {
            HistorySubcmd::Log => "log",
            HistorySubcmd::RevList { .. } => "rev-list",
            HistorySubcmd::Shortlog => "shortlog",
        }
    }
    #[inline]
    pub fn has_meta_patterns(&self) -> bool {
        !self.grep_patterns.is_empty()
            || !self.author_patterns.is_empty()
            || !self.committer_patterns.is_empty()
    }
    #[inline]
    pub fn has_active_diff_filter(&self) -> bool {
        self.diff_filter_mask != 0
    }
    #[inline]
    pub fn in_memory_skip(&self) -> usize {
        if self.reverse || self.follow || self.has_pickaxe || self.has_active_diff_filter() {
            0
        } else {
            self.skip_count.unwrap_or(0)
        }
    }
}

#[derive(Clone, Copy)]
enum Route {
    Walk,
    Diff,
    Render,
    WalkAndRender,
    WalkDiffRender,
}

#[derive(Default)]
struct RoutedArgs {
    walk: Vec<OsString>,
    diff: Vec<OsString>,
    render: Vec<OsString>,
}

impl RoutedArgs {
    fn push(&mut self, r: Route, tok: &OsString) {
        if matches!(r, Route::Walk | Route::WalkAndRender | Route::WalkDiffRender) {
            self.walk.push(tok.clone());
        }
        if matches!(r, Route::Diff | Route::WalkDiffRender) {
            self.diff.push(tok.clone());
        }
        if !matches!(r, Route::Walk) {
            self.render.push(tok.clone());
        }
    }
}

fn classify_two_token_flag(b: &[u8]) -> Option<Route> {
    match b {
        b"--glob" | b"--exclude" => Some(Route::Walk),
        f if in_words(
            f,
            "--since --after --until --before --max-age --min-age --author --committer --grep",
        ) =>
        {
            Some(Route::WalkDiffRender)
        }
        b"-I" | b"-O" | b"-l" | b"--diff-filter" => Some(Route::Diff),
        b"--date" => Some(Route::Render),
        _ => None,
    }
}

fn classify_single_token_flag(b: &[u8]) -> Option<Route> {
    const WALK_FLAGS: &str = "
        --all --branches --tags --remotes --not --no-min-parents --no-max-parents
        --exclude-first-parent-only --date-order --author-date-order --topo-order --full-history
        --dense --remove-empty --ancestry-path
    ";
    const WALK_DIFF_RENDER_FLAGS: &str = "
        --first-parent --no-merges --merges -i --regexp-ignore-case --mailmap --no-mailmap
        --use-mailmap --no-use-mailmap --no-notes --all-match --invert-grep -F --fixed-strings -E
        --extended-regexp -P --perl-regexp --basic-regexp
    ";
    const DIFF_FLAGS: &str = "
        --pickaxe-all --no-renames --find-copies-harder -D --irreversible-delete -R --full-diff -w
        --ignore-all-space -b --ignore-space-change --ignore-space-at-eol --ignore-cr-at-eol
        --ignore-blank-lines --text -a --no-textconv --textconv --ext-diff --no-ext-diff --binary
        --patience --minimal --histogram --relative --no-relative --no-prefix --default-prefix -U
        --unified
    ";
    const RENDER_FLAGS: &str = "
        -p -u --patch -s --no-patch --raw --stat --numstat --shortstat --dirstat --summary
        --name-only --name-status --oneline --pretty --abbrev-commit --no-abbrev-commit
        --full-index --color --no-color --decorate --no-decorate --show-signature
        --no-show-signature -z --word-diff --color-moved --no-color-moved --submodule
        --compact-summary
    ";
    const WALK_PFX: &str = "--branches= --tags= --remotes= --glob= --exclude= --min-parents= --max-parents= --ancestry-path=";
    const WALK_DIFF_RENDER_PFX: &str =
        "--author= --committer= --grep= --since= --after= --until= --before= --max-age= --min-age=";
    const DIFF_PFX: &str = "-M --find-renames -B --break-rewrites -C --find-copies -O -I --ignore-matching-lines= --diff-algorithm= --anchored= --relative= --src-prefix= --dst-prefix= -U --unified= --inter-hunk-context= -l --diff-filter=";
    const RENDER_PFX: &str = "--stat= --dirstat= --abbrev= --color= --decorate= --date= --word-diff= --word-diff-regex= --color-moved= --submodule=";

    for (words, r) in [
        (WALK_FLAGS, Route::Walk),
        (WALK_DIFF_RENDER_FLAGS, Route::WalkDiffRender),
        ("--notes", Route::WalkAndRender),
        (DIFF_FLAGS, Route::Diff),
        (RENDER_FLAGS, Route::Render),
    ] {
        if in_words(b, words) {
            return Some(r);
        }
    }
    for (pfxs, r) in [
        (WALK_PFX, Route::Walk),
        ("--notes=", Route::WalkAndRender),
        (WALK_DIFF_RENDER_PFX, Route::WalkDiffRender),
        (DIFF_PFX, Route::Diff),
        (RENDER_PFX, Route::Render),
    ] {
        if has_word_prefix(b, pfxs) {
            return Some(r);
        }
    }
    None
}

pub(super) fn parse_history_subcommand(
    mut subcmd_kind: HistorySubcmd,
    global_args: Vec<OsString>,
    cwd_override: Vec<OsString>,
    git_dir_override: Option<OsString>,
    cli_cfg: ConfigFacts,
    args: &[OsString],
) -> Option<LogPlan> {
    const SHORTLOG_FLAGS: &str = "-s --summary --no-summary -n --numbered --no-numbered -e --email --no-email -c --committer --no-committer --no-group -w";
    const REV_LIST_RENDER_FLAGS: &str =
        "--count --left-right --header --timestamp --commit-header --no-commit-header";
    const LOG_ONLY_SINGLE: &str = "--mailmap --no-mailmap --use-mailmap --no-use-mailmap --notes --show-signature --no-show-signature --decorate --no-decorate";
    const IGNORE_DIFF_FLAGS: &str = "-w --ignore-all-space -b --ignore-space-change --ignore-space-at-eol --ignore-cr-at-eol --ignore-blank-lines --relative";

    let (is_log, is_rev_list, is_shortlog) = (
        matches!(subcmd_kind, HistorySubcmd::Log),
        matches!(subcmd_kind, HistorySubcmd::RevList { .. }),
        matches!(subcmd_kind, HistorySubcmd::Shortlog),
    );
    let (opt_slice, pathspecs, had_dashdash) =
        match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
            Some(p) => (&args[..p], args[p + 1..].to_vec(), true),
            None => (args, Vec::new(), false),
        };

    let (mut out, mut positional_revs) = (RoutedArgs::default(), Vec::new());
    let (mut has_rev_generator, mut rev_list_count, mut rev_list_left_right) =
        (false, false, false);
    let (mut s_needle, mut g_needle): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    let (mut pickaxe_regex, mut ignore_case, mut reverse, mut first_parent) =
        (false, false, false, false);
    let (mut max_count, mut skip_count): (Option<usize>, Option<usize>) = (None, None);
    let (mut explicit_no_textconv, mut explicit_no_renames) = (false, false);
    let (mut cli_rename_limit, mut force_index_off) = (cli_cfg.rename_limit, cli_cfg.index_off);
    let (mut cli_copy_count, mut has_reverse_diff, mut has_merge_diff) =
        (0u8, false, is_log && cli_cfg.config_merge_diff);
    let (mut explicit_no_diff_merges, mut has_ignore_diff_flags, mut has_grep) =
        (false, false, false);
    let (mut grep_patterns, mut author_patterns, mut committer_patterns) =
        (Vec::new(), Vec::new(), Vec::new());
    let (mut all_match, mut invert_grep, mut cli_grep_mode) = (false, false, None);
    let (mut explicit_no_notes, mut explicit_no_mailmap, mut explicit_use_mailmap) =
        (false, false, false);
    let (mut no_merges, mut only_merges, mut saw_parent_bound) = (false, false, false);
    let (mut diff_filter_specs, mut has_full_diff) = (Vec::new(), false);
    let (mut min_commit_ts, mut max_commit_ts, mut has_since_bound, mut has_until_bound) =
        (None, None, false, false);
    let (mut has_complex_walk, mut has_bare_pretty, mut has_explicit_notes_flag) =
        (false, false, false);
    let (mut uses_custom_pretty_alias, mut format_requests_notes, mut non_head_revs, mut follow) =
        (false, false, false, false);

    let mut i = 0usize;
    while i < opt_slice.len() {
        let arg = &opt_slice[i];
        let b = arg.as_encoded_bytes();

        if !b.starts_with(b"-") {
            non_head_revs |= b != b"HEAD";
            positional_revs.push(arg.clone());
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }
        if b == b"--follow" {
            if !is_log {
                return None;
            }
            follow = true;
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }
        if is_shortlog {
            if b == b"--group" {
                let val = opt_slice.get(i + 1)?;
                out.push(Route::Render, arg);
                out.push(Route::Render, val);
                i += 2;
                continue;
            }
            let snec = b.len() >= 2
                && b[0] == b'-'
                && b[1] != b'-'
                && b[1..].iter().all(|c| b"snec".contains(c));
            if in_words(b, SHORTLOG_FLAGS) || has_any_prefix(b, &[b"--group=", b"-w"]) || snec {
                out.push(Route::Render, arg);
                i += 1;
                continue;
            }
            if b.starts_with(b"--committer=") {
                return None;
            }
        }
        if is_rev_list && in_words(b, REV_LIST_RENDER_FLAGS) {
            rev_list_count |= b == b"--count";
            rev_list_left_right |= b == b"--left-right";
            out.push(Route::Render, arg);
            i += 1;
            continue;
        }

        if b.len() >= 2 && (b.starts_with(b"-S") || b.starts_with(b"-G")) {
            if !is_log || s_needle.is_some() || g_needle.is_some() {
                return None;
            }
            out.push(Route::Diff, arg);
            let needle_vec = if b.len() == 2 {
                let val = opt_slice.get(i + 1)?;
                out.push(Route::Diff, val);
                i += 2;
                val.as_encoded_bytes().to_vec()
            } else {
                i += 1;
                b[2..].to_vec()
            };
            *(if b[1] == b'S' { &mut s_needle } else { &mut g_needle }) = Some(needle_vec);
            continue;
        }
        if b == b"--pickaxe-regex" {
            if !is_log {
                return None;
            }
            pickaxe_regex = true;
            out.push(Route::Diff, arg);
            i += 1;
            continue;
        }

        if (!is_shortlog && b == b"-n") || b == b"--max-count" {
            max_count = Some(parse_usize_bytes(opt_slice.get(i + 1)?.as_encoded_bytes())?);
            i += 2;
            continue;
        }
        let inline_max = (!is_shortlog)
            .then(|| b.strip_prefix(b"-n"))
            .flatten()
            .or_else(|| b.strip_prefix(b"--max-count="))
            .filter(|s| !s.is_empty())
            .or_else(|| (b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit)).then(|| &b[1..]));
        if let Some(n_bytes) = inline_max {
            max_count = Some(parse_usize_bytes(n_bytes)?);
            i += 1;
            continue;
        }
        if b == b"--skip" || b.starts_with(b"--skip=") {
            out.walk.push(arg.clone());
            let s_bytes = if let Some(s) = b.strip_prefix(b"--skip=") {
                i += 1;
                s
            } else {
                let val = opt_slice.get(i + 1)?;
                out.walk.push(val.clone());
                i += 2;
                val.as_encoded_bytes()
            };
            skip_count = Some(parse_usize_bytes(s_bytes)?);
            continue;
        }
        if b == b"--reverse" {
            (reverse, non_head_revs) = (!reverse, true);
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }

        if matches!(b, b"-m" | b"-c" | b"--cc" | b"--no-diff-merges")
            || b.starts_with(b"--diff-merges")
        {
            if !is_log {
                return None;
            }
            out.push(Route::Diff, arg);
            let is_off = if b == b"--diff-merges" {
                let val = opt_slice.get(i + 1)?;
                out.push(Route::Diff, val);
                i += 2;
                matches!(val.as_encoded_bytes(), b"off" | b"none")
            } else {
                i += 1;
                matches!(b, b"--no-diff-merges" | b"--diff-merges=off" | b"--diff-merges=none")
            };
            (has_merge_diff, explicit_no_diff_merges) = (!is_off, is_off);
            continue;
        }

        if has_any_prefix(b, &[b"--format=", b"--pretty="]) {
            out.render.push(arg.clone());
            let fmt = &b[b.iter().position(|&c| c == b'=').unwrap() + 1..];
            let (notes, walk_dep) = scan_format_placeholders(fmt);
            if walk_dep {
                return None;
            }
            format_requests_notes |= notes;
            uses_custom_pretty_alias |= !is_known_safe_pretty_name(fmt) && !fmt.contains(&b'%');
            i += 1;
            continue;
        }

        let mut apply_kv = |k: &[u8], v: &[u8]| match k {
            b"--grep" => {
                has_grep = true;
                grep_patterns.push(v.to_vec());
            }
            b"--author" => author_patterns.push(v.to_vec()),
            b"--committer" => committer_patterns.push(v.to_vec()),
            b"--since" | b"--after" | b"--max-age" => {
                has_since_bound = true;
                min_commit_ts = parse_git_date_bound(v, false, k == b"--max-age");
            }
            b"--until" | b"--before" | b"--min-age" => {
                has_until_bound = true;
                max_commit_ts = parse_git_date_bound(v, true, k == b"--min-age");
            }
            b"--diff-filter" => diff_filter_specs.push(v.to_vec()),
            _ => {}
        };

        if let Some(route) = classify_two_token_flag(b) {
            if !is_log && matches!(route, Route::Diff) {
                return None;
            }
            let val = opt_slice.get(i + 1)?;
            let vb = val.as_encoded_bytes();
            let walk_like = matches!(route, Route::Walk | Route::WalkAndRender);
            has_rev_generator |= b == b"--glob";
            non_head_revs |= walk_like;
            has_complex_walk |=
                walk_like && !in_words(b, "--since --after --max-age --until --before --min-age");
            if b != b"--notes" {
                apply_kv(b, vb);
            }
            has_ignore_diff_flags |= matches!(b, b"-I" | b"-O");
            if b == b"-l" {
                cli_rename_limit = Some(parse_git_i32_config(vb));
            }
            out.push(route, arg);
            out.push(route, val);
            i += 2;
            continue;
        }

        let route = classify_single_token_flag(b)?;
        let render_ok = in_words(b, "--oneline --pretty --abbrev-commit --no-abbrev-commit -z")
            || has_any_prefix(b, &[b"--abbrev=", b"--date="]);
        if !is_log
            && (matches!(route, Route::Diff)
                || in_words(b, LOG_ONLY_SINGLE)
                || has_any_prefix(b, &[b"--notes=", b"--decorate="])
                || (is_rev_list && (b.starts_with(b"--color") || b == b"--no-color"))
                || (matches!(route, Route::Render) && !render_ok))
        {
            return None;
        }
        let walk_like = matches!(route, Route::Walk | Route::WalkAndRender);
        has_rev_generator |= in_words(b, "--all --branches --tags --remotes")
            || has_word_prefix(b, "--branches= --tags= --remotes= --glob=");
        non_head_revs |= walk_like || matches!(b, b"--first-parent" | b"-P" | b"--perl-regexp");
        has_complex_walk |=
            walk_like && !in_words(b, "--all --branches --tags --remotes --not --full-history");
        first_parent |= b == b"--first-parent";
        no_merges |= b == b"--no-merges";
        only_merges |= b == b"--merges";
        saw_parent_bound |= matches!(b, b"--no-min-parents" | b"--no-max-parents")
            || has_any_prefix(b, &[b"--min-parents=", b"--max-parents="]);
        has_full_diff |= b == b"--full-diff";
        all_match |= b == b"--all-match";
        invert_grep |= b == b"--invert-grep";
        match b {
            b"--basic-regexp" => cli_grep_mode = Some(1),
            b"-E" | b"--extended-regexp" => cli_grep_mode = Some(2),
            b"-F" | b"--fixed-strings" => cli_grep_mode = Some(3),
            b"-P" | b"--perl-regexp" => cli_grep_mode = Some(4),
            b"--no-notes" => (explicit_no_notes, has_explicit_notes_flag) = (true, false),
            b"--notes" => (explicit_no_notes, has_explicit_notes_flag) = (false, true),
            b"--no-mailmap" | b"--no-use-mailmap" => {
                (explicit_no_mailmap, explicit_use_mailmap) = (true, false)
            }
            b"--mailmap" | b"--use-mailmap" => {
                (explicit_no_mailmap, explicit_use_mailmap) = (false, true)
            }
            _ => {}
        }
        if let Some(eq) = b.iter().position(|&c| c == b'=') {
            if &b[..eq] == b"--notes" {
                (explicit_no_notes, has_explicit_notes_flag) = (false, true);
            } else {
                apply_kv(&b[..eq], &b[eq + 1..]);
            }
        }
        ignore_case |= matches!(b, b"-i" | b"--regexp-ignore-case");
        has_reverse_diff |= b == b"-R";
        has_bare_pretty |= b == b"--pretty";
        explicit_no_textconv |= b == b"--no-textconv";
        if b == b"--no-renames" {
            explicit_no_renames = true;
        } else if has_word_prefix(b, "-M --find-renames -C --find-copies") {
            explicit_no_renames = false;
        }
        if let Some(rest) = b.strip_prefix(b"-l") {
            cli_rename_limit = Some(parse_git_i32_config(rest));
        }
        has_ignore_diff_flags |= in_words(b, IGNORE_DIFF_FLAGS)
            || has_word_prefix(b, "-I --ignore-matching-lines= -O --relative= --word-diff-regex=");
        if b == b"--find-copies-harder" || b.starts_with(b"-CC") {
            cli_copy_count = cli_copy_count.saturating_add(2);
            force_index_off = true;
        } else if has_any_prefix(b, &[b"-C", b"--find-copies"]) {
            cli_copy_count = cli_copy_count.saturating_add(1);
            force_index_off |= cli_copy_count >= 2 || !matches!(b, b"-C" | b"--find-copies");
        } else if matches!(b, b"--textconv" | b"--ext-diff")
            || has_any_prefix(b, &[b"-B", b"--break-rewrites"])
        {
            force_index_off = true;
        }
        out.push(route, arg);
        i += 1;
    }

    if is_rev_list {
        if (positional_revs.is_empty() && !has_rev_generator)
            || (rev_list_left_right && !rev_list_count)
        {
            return None;
        }
        subcmd_kind =
            HistorySubcmd::RevList { count_only: rev_list_count, left_right: rev_list_left_right };
    } else if is_shortlog
        && positional_revs.is_empty()
        && !has_rev_generator
        && !std::io::stdin().is_terminal()
    {
        return None;
    }

    let ok_follow = !follow
        || (had_dashdash
            && pathspecs.len() == 1
            && !reverse
            && !has_reverse_diff
            && skip_count.unwrap_or(0) == 0
            && !has_complex_walk
            && !has_merge_diff
            && !has_full_diff);
    if !ok_follow
        || (g_needle.is_some() && pickaxe_regex)
        || (no_merges && only_merges)
        || (saw_parent_bound && (no_merges || only_merges))
        || (has_merge_diff && !pathspecs.is_empty() && !first_parent)
        || (has_grep && (has_bare_pretty || has_explicit_notes_flag || uses_custom_pretty_alias))
    {
        return None;
    }
    let (diff_filter_mask, diff_filter_neg_only) =
        crate::needle::eval_git_diff_filter_mask(&diff_filter_specs).ok()?;
    // Git 2.36..=2.50 left `revs->diff == 0` on standalone negative-only `--diff-filter=d`.
    if diff_filter_neg_only && s_needle.is_none() && g_needle.is_none() {
        return None;
    }
    if skip_count.is_some_and(|k| k > 0)
        && (reverse || s_needle.is_some() || g_needle.is_some() || diff_filter_mask != 0)
    {
        (non_head_revs, has_complex_walk) = (true, true);
    }

    let has_meta = (!grep_patterns.is_empty() && !invert_grep)
        || !author_patterns.is_empty()
        || !committer_patterns.is_empty();
    let has_fast_walk_pred =
        (min_commit_ts.is_some() || max_commit_ts.is_some() || only_merges) && !has_complex_walk;
    let has_pure_count = rev_list_count && !has_complex_walk && pathspecs.is_empty();
    let (has_pickaxe, needle, pickaxe_kind) = match (s_needle, g_needle) {
        (Some(s), None) => {
            (true, s, if pickaxe_regex { PickaxeKind::RegexS } else { PickaxeKind::LiteralS })
        }
        (None, Some(g)) => (true, g, PickaxeKind::GrepG),
        (None, None) => {
            let no_pred = !has_meta
                && diff_filter_mask == 0
                && !has_fast_walk_pred
                && !has_pure_count
                && (!had_dashdash || pathspecs.is_empty() || has_complex_walk);
            if pickaxe_regex || force_index_off || no_pred {
                return None;
            }
            (false, Vec::new(), PickaxeKind::LiteralS)
        }
        (Some(_), Some(_)) => return None,
    };
    if reverse && let Some(n) = max_count {
        out.walk.push(OsString::from(format!("-n{n}")));
    }

    Some(LogPlan {
        subcmd_kind,
        global_args,
        cwd_override,
        git_dir_override,
        cli_cfg,
        walk_args: out.walk,
        verify_diff_args: out.diff,
        render_args: out.render,
        positional_revs,
        is_plain_head_walk: !non_head_revs && pathspecs.is_empty(),
        is_plain_head_revs: !non_head_revs,
        pathspecs,
        had_dashdash,
        has_pickaxe,
        has_grep,
        needle,
        pickaxe_kind,
        grep_patterns,
        author_patterns,
        committer_patterns,
        all_match,
        invert_grep,
        cli_grep_mode,
        explicit_no_notes,
        explicit_no_mailmap,
        explicit_use_mailmap,
        no_merges,
        only_merges,
        render_full_history: false,
        diff_filter_mask,
        has_full_diff,
        min_commit_ts,
        max_commit_ts,
        has_since_bound,
        has_until_bound,
        skip_count,
        ignore_case,
        max_count,
        reverse,
        force_index_off,
        cli_copy_count,
        has_reverse_diff,
        has_merge_diff,
        explicit_no_diff_merges,
        has_ignore_diff_flags,
        explicit_no_textconv,
        explicit_no_renames,
        cli_rename_limit,
        uses_custom_pretty_alias,
        format_requests_notes,
        follow,
    })
}

const MIN_FAST_EPOCH_SECS: u64 = 946_684_800; // 2000-01-01T00:00:00Z
const MAX_FAST_APPROXIDATE_SECS: u64 = 4_102_358_400; // 2099-12-31T00:00:00Z (`tm_year < 200` in all TZs)

fn parse_u32_fixed(s: &[u8]) -> Option<u32> {
    (!s.is_empty() && s.iter().all(u8::is_ascii_digit))
        .then(|| s.iter().try_fold(0u32, |v, &b| v.checked_mul(10)?.checked_add((b - b'0') as u32)))
        .flatten()
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(2000..=2099).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if d > max_d {
        return None;
    }
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let doy = (153 * ((m as i64) + if m > 2 { -3 } else { 9 }) + 2) / 5 + (d as i64) - 1;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468)
}

/// Parses epoch, ISO-8601, slash/dot, and relative human date strings into a conservative
/// `ZGITIDX1` commit-time bound while stock `git` still enforces exact second boundaries.
pub fn parse_git_date_bound(raw: &[u8], is_upper_bound: bool, is_age_flag: bool) -> Option<u64> {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return None;
    }
    let floor_ok = |ts: u64| (ts >= MIN_FAST_EPOCH_SECS).then_some(ts);
    if is_age_flag {
        return s
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| std::str::from_utf8(s).ok()?.parse::<u64>().ok().and_then(floor_ok))
            .flatten();
    }
    let approx_ok =
        |ts: u64| (MIN_FAST_EPOCH_SECS..MAX_FAST_APPROXIDATE_SECS).contains(&ts).then_some(ts);
    let shift = |base: u64, up: u64, dn: u64| {
        approx_ok(if is_upper_bound { base.saturating_add(up) } else { base.saturating_sub(dn) })
    };
    let parse_epoch =
        |d: &[u8]| std::str::from_utf8(d).ok()?.parse::<u64>().ok().and_then(approx_ok);

    if let Some(rel) = parse_relative_git_date_bound(s, is_upper_bound) {
        return approx_ok(rel);
    }
    if let Some(rest) = s.strip_prefix(b"@") {
        let end = rest.iter().position(|b| b.is_ascii_whitespace()).unwrap_or(rest.len());
        let (digits, tz) = (&rest[..end], rest[end..].trim_ascii());
        let ok_tz = tz.is_empty()
            || (tz.len() == 5
                && matches!(tz[0], b'+' | b'-')
                && tz[1..].iter().all(u8::is_ascii_digit));
        return ((1..=12).contains(&digits.len())
            && digits.iter().all(u8::is_ascii_digit)
            && ok_tz)
            .then(|| parse_epoch(digits))
            .flatten();
    }
    if (9..=12).contains(&s.len()) && s.iter().all(u8::is_ascii_digit) {
        return parse_epoch(s);
    }
    if s.len() < 10 || !matches!(s[4], b'-' | b'/' | b'.') || s[7] != s[4] {
        return None;
    }
    let days = days_from_civil(
        parse_u32_fixed(&s[0..4])? as i64,
        parse_u32_fixed(&s[5..7])?,
        parse_u32_fixed(&s[8..10])?,
    )?;
    let utc_midnight = u64::try_from(days * 86_400).ok()?;
    if s.len() == 10 {
        return shift(utc_midnight, 40 * 3600, 16 * 3600);
    }
    if s[4] != b'-' || !matches!(s[10], b'T' | b't' | b' ') || s.len() < 16 || s[13] != b':' {
        return None;
    }
    let (hh, mm) = (parse_u32_fixed(&s[11..13])?, parse_u32_fixed(&s[14..16])?);
    let (ss, mut pos) = if s.get(16) == Some(&b':') {
        (parse_u32_fixed(s.get(17..19)?)?, 19usize)
    } else {
        (0u32, 16usize)
    };
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut had_frac = false;
    if s.get(pos) == Some(&b'.') {
        let fdigits = s[pos + 1..].iter().take_while(|b| b.is_ascii_digit()).count();
        if fdigits == 0 {
            return None;
        }
        pos += 1 + fdigits;
        had_frac = true;
    }
    let tz = s[pos..].trim_ascii_start();
    let base_secs = days * 86_400 + (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64);
    if tz.is_empty() {
        return shift(u64::try_from(base_secs).ok()?, 16 * 3600 + 60, 16 * 3600 + 60);
    }
    let offset_secs: i64 = if matches!(tz, b"Z" | b"z") {
        0
    } else if matches!(tz[0], b'+' | b'-') {
        let sign = if tz[0] == b'+' { 1i64 } else { -1i64 };
        let (th, tm) = match &tz[1..] {
            [a, b, b':', c, d] | [a, b, c, d] => {
                (parse_u32_fixed(&[*a, *b])?, parse_u32_fixed(&[*c, *d])?)
            }
            [a, b] => (parse_u32_fixed(&[*a, *b])?, 0),
            _ => return None,
        };
        if th > 14 || tm > 59 {
            return None;
        }
        sign * ((th as i64) * 3600 + (tm as i64) * 60)
    } else {
        return None;
    };
    let ts = u64::try_from(base_secs - offset_secs).ok()?;
    if had_frac { shift(ts, 1, 1) } else { approx_ok(ts) }
}

fn parse_relative_git_date_bound(s: &[u8], is_upper_bound: bool) -> Option<u64> {
    if s.len() > 64 || !s.is_ascii() || std::env::var_os("GIT_TEST_DATE_NOW").is_some() {
        return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let shift = |base: u64, up: u64, dn: u64| {
        if is_upper_bound { base.saturating_add(up) } else { base.saturating_sub(dn) }
    };
    let lc: Vec<u8> = s
        .iter()
        .map(|&b| if b"._,-".contains(&b) { b' ' } else { b.to_ascii_lowercase() })
        .collect();
    let toks: Vec<&[u8]> = lc.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty()).collect();
    match toks.as_slice() {
        [b"now" | b"today"] => return Some(shift(now, 36 * 3600, 36 * 3600)),
        [b"yesterday"] => return Some(shift(now, 12 * 3600, 60 * 3600)),
        _ => {}
    }
    if toks.last().copied() != Some(b"ago") || toks.len() < 3 {
        return None;
    }
    let body = &toks[..toks.len() - 1];
    let (mut lo_delta, mut hi_delta, mut idx) = (0u64, 0u64, 0usize);
    while idx < body.len() {
        if body[idx] == b"and" {
            idx += 1;
            continue;
        }
        let d = body[idx];
        if d.is_empty() || (d.len() >= 3 && d[0] == b'0') || !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let qty: u64 =
            std::str::from_utf8(d).ok()?.parse().ok().filter(|&q| (1..=100_000).contains(&q))?;
        let u = body.get(idx + 1)?.strip_suffix(b"s").unwrap_or(body[idx + 1]);
        let (u_min, u_max): (u64, u64) = match u {
            b"second" => (1, 1),
            b"minute" => (60, 60),
            b"hour" => (3600, 3600),
            b"day" => (86_400, 86_400),
            b"week" => (7 * 86_400, 7 * 86_400),
            b"month" => (27 * 86_400, 32 * 86_400),
            b"year" => (364 * 86_400, 367 * 86_400),
            _ => return None,
        };
        lo_delta = lo_delta.checked_add(qty.checked_mul(u_min)?)?;
        hi_delta = hi_delta.checked_add(qty.checked_mul(u_max)?)?;
        idx += 2;
    }
    Some(if is_upper_bound {
        now.saturating_sub(lo_delta).saturating_add(36 * 3600)
    } else {
        now.saturating_sub(hi_delta).saturating_sub(36 * 3600)
    })
}

/// Single-pass `%`-placeholder scanner returning `(mentions_notes, uses_walk_dependent)`.
pub fn scan_format_placeholders(fmt: &[u8]) -> (bool, bool) {
    let (mut notes, mut walk_dep, mut i) = (false, false, 0usize);
    while i + 1 < fmt.len() {
        if fmt[i] == b'%' {
            let mut j = i + 1;
            if fmt[j] == b'%' {
                i += 2;
                continue;
            }
            while j < fmt.len() && matches!(fmt[j], b'+' | b'-' | b' ') {
                j += 1;
            }
            if j < fmt.len() {
                notes |= fmt[j] == b'N';
                walk_dep |= matches!(fmt[j], b'm' | b'S');
            }
        }
        i += 1;
    }
    (notes, walk_dep)
}

pub fn is_known_safe_pretty_name(fmt: &[u8]) -> bool {
    in_words(fmt, "oneline short medium full fuller reference email raw mboxrd")
        || has_any_prefix(fmt, &[b"format:", b"tformat:"])
}

fn parse_usize_bytes(b: &[u8]) -> Option<usize> {
    usize::try_from(std::str::from_utf8(b).ok()?.parse::<i32>().ok()?).ok()
}
