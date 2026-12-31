//! Strict allowlist parser for `git` invocations and unified config facts.

mod config;
mod history;

use std::ffi::OsString;

pub use config::*;
pub use history::*;

#[inline]
pub(super) fn in_words(tok: &[u8], words: &str) -> bool {
    words.as_bytes().split(u8::is_ascii_whitespace).any(|w| !w.is_empty() && w == tok)
}

#[inline]
pub(super) fn has_word_prefix(b: &[u8], pfxs: &str) -> bool {
    pfxs.as_bytes().split(u8::is_ascii_whitespace).any(|p| !p.is_empty() && b.starts_with(p))
}

#[inline]
pub(super) fn has_any_prefix(b: &[u8], pfxs: &[&[u8]]) -> bool {
    pfxs.iter().any(|p| b.starts_with(p))
}

#[inline]
fn pre_dashdash(args: &[OsString]) -> &[OsString] {
    args.iter().position(|a| a.as_encoded_bytes() == b"--").map_or(args, |p| &args[..p])
}

#[derive(Clone, Debug)]
pub enum CommandRoute {
    ZgitMeta(MetaCmd),
    DirectExec,
    GuardedReadOnly { is_empty_tree_diff: bool },
    AcceleratedLog(Box<LogPlan>),
}

#[derive(Clone, Debug, Default)]
pub struct MetaTarget {
    pub global_args: Vec<OsString>,
    pub cwd_override: Vec<OsString>,
    pub git_dir_override: Option<OsString>,
    pub cli_cfg: ConfigFacts,
    pub bench_json: bool,
    pub bench_min_speedup: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheAction {
    Status { json: bool },
    Gc,
    Warm { dirs: Vec<OsString> },
}

#[derive(Clone, Debug)]
pub enum MetaCmd {
    Version,
    Help,
    Doctor(Box<MetaTarget>),
    RebuildIndex(Box<MetaTarget>),
    Bench(Box<MetaTarget>),
    Verify { git_args: Vec<OsString> },
    AuditAgents { fix: bool },
    Stats(crate::stats::StatsAction),
    Cache(CacheAction),
    Update(Vec<OsString>),
    AutoUpdate(Vec<OsString>),
    Invalid(&'static str),
}

pub fn classify_invocation(argv: &[OsString], invoked_as_zgit: bool) -> CommandRoute {
    const GLOBAL_FLAGS: &str = "
        -p --paginate -P --no-pager --no-replace-objects --literal-pathspecs --glob-pathspecs
        --noglob-pathspecs --icase-pathspecs --no-optional-locks
    ";
    const GUARDED_RO_SUBCMDS: &str = "
        diff-tree last-modified show log blame rev-list grep cat-file rev-parse shortlog describe
        merge-base for-each-ref ls-tree show-ref name-rev cherry whatchanged verify-commit
        verify-tag check-ignore check-attr check-mailmap check-ref-format var
    ";

    if argv.is_empty() {
        return CommandRoute::DirectExec;
    }
    let meta1 = |ok: MetaCmd, u: &'static str| {
        CommandRoute::ZgitMeta(if argv.len() == 1 { ok } else { MetaCmd::Invalid(u) })
    };
    match argv[0].as_encoded_bytes() {
        b"--zgit-version" => return meta1(MetaCmd::Version, "usage: zgit --zgit-version"),
        b"--zgit-help" => return meta1(MetaCmd::Help, "usage: zgit --zgit-help"),
        b"--doctor" if invoked_as_zgit => {
            return meta1(MetaCmd::Doctor(Box::default()), "usage: zgit [-C <repo>] --doctor");
        }
        b"--rebuild-index" if invoked_as_zgit => {
            return meta1(
                MetaCmd::RebuildIndex(Box::default()),
                "usage: zgit [-C <repo>] --rebuild-index",
            );
        }
        b"--bench" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(parse_bench_meta(MetaTarget::default(), &argv[1..]));
        }
        b"--verify" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(MetaCmd::Verify { git_args: argv[1..].to_vec() });
        }
        b"--audit-agents" if invoked_as_zgit => {
            let fix = argv.get(1).is_some_and(|a| a.as_encoded_bytes() == b"--fix");
            let ok = argv.len() == 1 || (argv.len() == 2 && fix);
            return CommandRoute::ZgitMeta(if ok {
                MetaCmd::AuditAgents { fix }
            } else {
                MetaCmd::Invalid("usage: zgit --audit-agents [--fix]")
            });
        }
        b"--stats" if invoked_as_zgit => {
            use crate::stats::StatsAction;
            let act = match (argv.len(), argv.get(1).map(|a| a.as_encoded_bytes())) {
                (1, None) => Some(StatsAction::Show { json: false }),
                (2, Some(b"--json")) => Some(StatsAction::Show { json: true }),
                (2, Some(b"--enable")) => Some(StatsAction::Enable),
                (2, Some(b"--disable")) => Some(StatsAction::Disable),
                (2, Some(b"--reset")) => Some(StatsAction::Reset),
                _ => None,
            };
            let inv =
                MetaCmd::Invalid("usage: zgit --stats [--enable | --disable | --reset | --json]");
            return CommandRoute::ZgitMeta(act.map_or(inv, MetaCmd::Stats));
        }
        b"--cache" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(parse_cache_meta(&argv[1..]));
        }
        b"--update" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(MetaCmd::Update(argv[1..].to_vec()));
        }
        b"--auto-update" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(MetaCmd::AutoUpdate(argv[1..].to_vec()));
        }
        b"--help" | b"-h" if invoked_as_zgit && argv.len() == 1 => {
            return CommandRoute::ZgitMeta(MetaCmd::Help);
        }
        b"--version" | b"-v" if invoked_as_zgit && argv.len() == 1 => {
            return CommandRoute::ZgitMeta(MetaCmd::Version);
        }
        _ => {}
    }

    let (mut global_args, mut cwd_override) = (Vec::new(), Vec::new());
    let (mut git_dir_override, mut cli_cfg, mut idx) = (None, ConfigFacts::default(), 0usize);

    while idx < argv.len() {
        let b = argv[idx].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        match b {
            b"-C" | b"-c" | b"--git-dir" | b"--work-tree" => {
                let Some(val) = argv.get(idx + 1) else { return CommandRoute::DirectExec };
                match b {
                    b"-C" => cwd_override.push(val.clone()),
                    b"-c" => {
                        let kv = val.as_encoded_bytes();
                        let (k, v) = kv
                            .iter()
                            .position(|&c| c == b'=')
                            .map_or((kv, None), |e| (&kv[..e], Some(&kv[e + 1..])));
                        cli_cfg.apply_dotted_opt(k, v);
                    }
                    b"--git-dir" => git_dir_override = Some(val.clone()),
                    _ => {}
                }
                global_args.push(argv[idx].clone());
                global_args.push(val.clone());
                idx += 2;
            }
            b"--bare" => {
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            f if in_words(f, GLOBAL_FLAGS) || b.starts_with(b"--work-tree=") => {
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            _ if b.starts_with(b"--git-dir=") => {
                git_dir_override = Some(slice_os(&argv[idx], b"--git-dir=".len()));
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            b"--doctor" | b"--rebuild-index" if invoked_as_zgit => {
                let t = Box::new(MetaTarget {
                    global_args,
                    cwd_override,
                    git_dir_override,
                    cli_cfg,
                    ..MetaTarget::default()
                });
                return CommandRoute::ZgitMeta(match (idx + 1 == argv.len(), b == b"--doctor") {
                    (true, true) => MetaCmd::Doctor(t),
                    (true, false) => MetaCmd::RebuildIndex(t),
                    (false, true) => {
                        MetaCmd::Invalid("usage: zgit [-C <dir>] [--git-dir <dir>] --doctor")
                    }
                    (false, false) => {
                        MetaCmd::Invalid("usage: zgit [-C <dir>] [--git-dir <dir>] --rebuild-index")
                    }
                });
            }
            b"--bench" if invoked_as_zgit => {
                let t = MetaTarget {
                    global_args,
                    cwd_override,
                    git_dir_override,
                    cli_cfg,
                    ..MetaTarget::default()
                };
                return CommandRoute::ZgitMeta(parse_bench_meta(t, &argv[idx + 1..]));
            }
            b"--verify" if invoked_as_zgit => {
                global_args.extend_from_slice(&argv[idx + 1..]);
                return CommandRoute::ZgitMeta(MetaCmd::Verify { git_args: global_args });
            }
            b"--cache" if invoked_as_zgit => {
                return CommandRoute::ZgitMeta(parse_cache_meta(&argv[idx + 1..]));
            }
            b"--update" if invoked_as_zgit => {
                return CommandRoute::ZgitMeta(MetaCmd::Update(argv[idx + 1..].to_vec()));
            }
            b"--auto-update" if invoked_as_zgit => {
                return CommandRoute::ZgitMeta(MetaCmd::AutoUpdate(argv[idx + 1..].to_vec()));
            }
            _ => return CommandRoute::DirectExec,
        }
    }

    let Some(subcmd) = argv.get(idx) else { return CommandRoute::DirectExec };
    let rest = &argv[idx + 1..];
    let first = rest.first().map(|a| a.as_encoded_bytes());
    let ro = |is_empty_tree_diff: bool| CommandRoute::GuardedReadOnly { is_empty_tree_diff };

    match subcmd.as_encoded_bytes() {
        s @ (b"log" | b"rev-list" | b"shortlog") if !cli_cfg.passthrough_only => {
            let kind = match s {
                b"log" => HistorySubcmd::Log,
                b"rev-list" => HistorySubcmd::RevList { count_only: false, left_right: false },
                _ => HistorySubcmd::Shortlog,
            };
            let plan = history::parse_history_subcommand(
                kind,
                global_args,
                cwd_override,
                git_dir_override,
                cli_cfg,
                rest,
            );
            plan.map_or_else(|| ro(false), |p| CommandRoute::AcceleratedLog(Box::new(p)))
        }
        b"diff" => ro(detect_shareable_diff(rest)),
        b"diff-index" | b"diff-files" => ro(detect_shareable_plumbing_diff(rest)),
        b"range-diff" => ro(detect_shareable_range_diff(rest)),
        b"status" => ro(detect_bounded_status(rest)),
        b"ls-files" => ro(detect_bounded_ls_files(rest)),
        b"refs" if matches!(first, Some(b"list" | b"exists" | b"verify")) => ro(false),
        b"repo" if matches!(first, Some(b"info" | b"structure")) => ro(false),
        b"worktree" if first == Some(b"list") => ro(false),
        b"submodule" if matches!(first, Some(b"status" | b"summary")) => ro(false),
        b"symbolic-ref" if detect_readonly_symbolic_ref(rest) => ro(false),
        b"reflog" if detect_readonly_reflog(rest) => ro(false),
        b"branch" if detect_readonly_ref_cmd(rest, false) => ro(false),
        b"tag" if detect_readonly_ref_cmd(rest, true) => ro(false),
        b"config" if detect_readonly_config(rest) => ro(false),
        s if in_words(s, GUARDED_RO_SUBCMDS) => ro(false),
        _ => CommandRoute::DirectExec,
    }
}

#[inline]
pub(crate) fn has_unshareable_special_arg(args: &[OsString]) -> bool {
    args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        let stdin_or_file_opt = b == b"--stdin"
            || b.starts_with(b"--pathspec-from-file")
            || (b.starts_with(b"-")
                && b.ends_with(b"=-")
                && !b.starts_with(b"-S")
                && !b.starts_with(b"-G"));
        let unix_dev = stdin_or_file_opt
            || b == b"-"
            || b.windows(5).any(|w| w == b"/dev/")
            || b.windows(6).any(|w| w == b"/proc/");
        #[cfg(windows)]
        return unix_dev || b.eq_ignore_ascii_case(b"NUL") || b.starts_with(b"\\\\.\\");
        #[cfg(not(windows))]
        unix_dev
    })
}

fn detect_shareable_diff(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let mut rev_args = 0usize;
    for a in pre_dashdash(args) {
        let b = a.as_encoded_bytes();
        if matches!(b, b"--no-index" | b"--ext-diff")
            || has_any_prefix(b, &[b"--output", b"-O", b"-S", b"-G", b"--pickaxe"])
        {
            return false;
        }
        if !b.starts_with(b"-") {
            rev_args += if b.windows(2).any(|w| w == b"..") { 2 } else { 1 };
        }
    }
    rev_args <= 4
}

pub fn detect_shareable_plumbing_diff(args: &[OsString]) -> bool {
    !has_unshareable_special_arg(args)
        && !pre_dashdash(args).iter().any(|a| {
            let b = a.as_encoded_bytes();
            matches!(b, b"--stdin" | b"--ext-diff")
                || has_any_prefix(b, &[b"--output", b"-O", b"-S", b"-G", b"--pickaxe"])
        })
}

fn detect_shareable_range_diff(args: &[OsString]) -> bool {
    !has_unshareable_special_arg(args)
        && !args.iter().any(|a| {
            let b = a.as_encoded_bytes();
            b == b"--ext-diff" || has_any_prefix(b, &[b"--output", b"-O"])
        })
}

fn detect_readonly_symbolic_ref(args: &[OsString]) -> bool {
    let (mut pos, mut saw_dd) = (0usize, false);
    for a in args {
        let b = a.as_encoded_bytes();
        if saw_dd {
            pos += 1;
        } else if b == b"--" {
            saw_dd = true;
        } else if b == b"--delete"
            || (b.starts_with(b"-")
                && !b.starts_with(b"--")
                && b[1..].iter().any(|c| b"dm".contains(c)))
        {
            return false;
        } else if !b.starts_with(b"-") {
            pos += 1;
        }
    }
    pos == 1
}

pub fn is_shareable_grep(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let mut skip_next = false;
    for a in args {
        let b = a.as_encoded_bytes();
        if skip_next {
            if b == b"--" {
                return false;
            }
            skip_next = false;
            continue;
        }
        if b == b"--" {
            break;
        }
        if b == b"--regexp" {
            skip_next = true;
            continue;
        }
        if in_words(b, "--no-index --untracked -O --open-files-in-pager -f --file")
            || has_any_prefix(b, &[b"-O", b"--open-files-in-pager=", b"-f", b"--file="])
        {
            return false;
        }
        if b.starts_with(b"-") && !b.starts_with(b"--") {
            for (idx, &ch) in b[1..].iter().enumerate() {
                match ch {
                    b'f' | b'O' => return false,
                    b'e' | b'A' | b'B' | b'C' | b'm' => {
                        skip_next = idx + 2 == b.len();
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    !skip_next
}

fn detect_readonly_reflog(args: &[OsString]) -> bool {
    match args.first().map(|a| a.as_encoded_bytes()) {
        None | Some(b"show" | b"list" | b"exists") => true,
        Some(b) if b.starts_with(b"-") => {
            !args.iter().any(|a| in_words(a.as_encoded_bytes(), "expire delete drop write"))
        }
        _ => false,
    }
}

fn detect_readonly_ref_cmd(args: &[OsString], is_tag: bool) -> bool {
    const Q_FLAGS: &str = "--contains --no-contains --merged --no-merged --points-at";
    const Q_PFX: &str = "--contains= --no-contains= --merged= --no-merged= --points-at=";
    const BR_WRITE: &str = "
        -d -D --delete -m -M --move -c -C --copy -u --set-upstream-to --unset-upstream
        --edit-description -f --force --create-reflog -t --track --no-track
    ";
    const TAG_WRITE: &str = "
        -d --delete -a --annotate -s --sign -u --local-user -f --force -m --message -F --file
        --cleanup --create-reflog
    ";
    const BR_DISP: &str = "-a --all -r --remotes -v -vv --verbose -i --ignore-case --abbrev --no-abbrev --color --no-color --column --no-column";
    const TAG_DISP: &str = "-i --ignore-case --color --no-color --column --no-column";

    if args.is_empty() {
        return true;
    }
    let (write_w, write_p, disp_w, disp_p) = if is_tag {
        (
            TAG_WRITE,
            "-m -u -F --local-user= --message= --file= --cleanup=",
            TAG_DISP,
            "--format= --sort= --color= --column=",
        )
    } else {
        (
            BR_WRITE,
            "--set-upstream-to= --track=",
            BR_DISP,
            "--format= --sort= --color= --column= --abbrev=",
        )
    };
    let (mut explicit_query, mut positionals, mut i) = (false, 0usize, 0usize);
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if b == b"--" {
            positionals += args.len().saturating_sub(i + 1);
            break;
        }
        let is_q1 = matches!(b, b"-l" | b"--list")
            || (!is_tag && b == b"--show-current")
            || (is_tag && (matches!(b, b"-v" | b"--verify") || b.starts_with(b"-n")))
            || has_word_prefix(b, Q_PFX);
        if !b.starts_with(b"-") {
            positionals += 1;
            i += 1;
        } else if in_words(b, write_w) || has_word_prefix(b, write_p) {
            return false;
        } else if in_words(b, Q_FLAGS) {
            explicit_query = true;
            i += if args.get(i + 1).is_some_and(|n| !n.as_encoded_bytes().starts_with(b"-")) {
                2
            } else {
                1
            };
        } else if matches!(b, b"--format" | b"--sort") {
            i += 2;
        } else if is_q1 {
            explicit_query = true;
            i += 1;
        } else if in_words(b, disp_w) || has_word_prefix(b, disp_p) {
            i += 1;
        } else {
            return false;
        }
    }
    explicit_query || (!is_tag && positionals == 0)
}

fn detect_readonly_config(args: &[OsString]) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Act {
        None,
        List,
        Get1Or2,
        GetUrlMatch,
    }
    const GET_2TOK: &str = "-f --file --blob --default --type --value --url";
    const WRITE_FLAGS: &str =
        "--unset --unset-all --add --replace-all --rename-section --remove-section -e --edit";

    if let Some(first) = args.first().map(|a| a.as_encoded_bytes()) {
        if in_words(first, "set unset rename-section remove-section edit") {
            return false;
        }
        if first == b"list" {
            return args[1..].iter().all(|a| {
                let b = a.as_encoded_bytes();
                b.starts_with(b"-") && b != b"--"
            });
        }
        if first == b"get" {
            let (mut pos, mut saw_dd, mut i) = (0usize, false, 1usize);
            while i < args.len() {
                let b = args[i].as_encoded_bytes();
                if saw_dd {
                    pos += 1;
                } else if b == b"--" {
                    saw_dd = true;
                } else if in_words(b, GET_2TOK) {
                    if i + 1 >= args.len() {
                        return false;
                    }
                    i += 2;
                    continue;
                } else if !b.starts_with(b"-") {
                    pos += 1;
                }
                i += 1;
            }
            return pos == 1;
        }
    }

    let (mut act, mut pos, mut saw_dd, mut i) = (Act::None, 0usize, false, 0usize);
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if saw_dd || pos > 0 {
            pos += 1;
            i += 1;
            continue;
        }
        if b == b"--" {
            saw_dd = true;
            i += 1;
            continue;
        }
        if in_words(b, WRITE_FLAGS) {
            return false;
        }
        if in_words(b, "-f --file --blob --default --type") {
            if i + 1 >= args.len() {
                return false;
            }
            i += 2;
            continue;
        }
        let next = match b {
            b"-l" | b"--list" => Some(Act::List),
            b"--get" | b"--get-all" | b"--get-regexp" => Some(Act::Get1Or2),
            b"--get-urlmatch" => Some(Act::GetUrlMatch),
            _ => None,
        };
        if let Some(na) = next {
            if act != Act::None {
                return false;
            }
            act = na;
        } else if !b.starts_with(b"-") {
            pos += 1;
        }
        i += 1;
    }
    match act {
        Act::None => false,
        Act::List => pos == 0,
        Act::Get1Or2 => (1..=2).contains(&pos),
        Act::GetUrlMatch => pos == 2,
    }
}

fn detect_bounded_status(args: &[OsString]) -> bool {
    const FLAGS: &str = "
        -s --short --long --porcelain -b --branch -z -u -uno -unormal -uall --untracked-files
        --ignored --ahead-behind --no-ahead-behind --renames --no-renames --find-renames
        --ignore-submodules --show-stash --no-column --column
    ";
    const PFX: &str = "--porcelain= --untracked-files= --ignored= --find-renames= -M --ignore-submodules= --column=";
    !has_unshareable_special_arg(args)
        && pre_dashdash(args).iter().all(|a| {
            let b = a.as_encoded_bytes();
            let sbz = b.len() >= 2
                && b[0] == b'-'
                && b[1] != b'-'
                && b[1..].iter().all(|c| b"sbz".contains(c));
            b != b"--stdin"
                && !b.starts_with(b"--pathspec-from-file")
                && (in_words(b, FLAGS) || has_word_prefix(b, PFX) || sbz)
        })
}

fn detect_bounded_ls_files(args: &[OsString]) -> bool {
    !has_unshareable_special_arg(args)
        && !pre_dashdash(args).iter().any(|a| {
            let b = a.as_encoded_bytes();
            matches!(b, b"--stdin" | b"--help" | b"-h")
                || (b.starts_with(b"-") && !b.starts_with(b"--") && b[1..].contains(&b'X'))
                || has_word_prefix(
                    b,
                    "--pathspec-from-file -X --exclude-from --exclude-per-directory",
                )
        })
}

fn parse_bench_meta(mut target: MetaTarget, rest: &[OsString]) -> MetaCmd {
    const USAGE: &str =
        "usage: zgit [-C <dir>] [--git-dir <dir>] --bench [--json] [--min-speedup <X>] [repo]";
    let parse_pos_f64 = |s: &str| s.parse::<f64>().ok().filter(|x| x.is_finite() && *x > 0.0);
    let (mut repo_arg, mut i) = (None, 0usize);
    while i < rest.len() {
        let b = rest[i].as_encoded_bytes();
        if b == b"--json" {
            target.bench_json = true;
            i += 1;
        } else if b == b"--min-speedup" {
            let Some(x) = rest.get(i + 1).and_then(|s| s.to_str()).and_then(parse_pos_f64) else {
                return MetaCmd::Invalid(USAGE);
            };
            target.bench_min_speedup = Some(x);
            i += 2;
        } else if let Some(v_b) = b.strip_prefix(b"--min-speedup=") {
            let Some(x) = std::str::from_utf8(v_b).ok().and_then(parse_pos_f64) else {
                return MetaCmd::Invalid(USAGE);
            };
            target.bench_min_speedup = Some(x);
            i += 1;
        } else if b.starts_with(b"-") || repo_arg.is_some() {
            return MetaCmd::Invalid(USAGE);
        } else {
            repo_arg = Some(rest[i].clone());
            i += 1;
        }
    }
    if let Some(d) = repo_arg {
        target.global_args.push(OsString::from("-C"));
        target.global_args.push(d.clone());
        target.cwd_override.push(d);
    }
    MetaCmd::Bench(Box::new(target))
}

fn parse_cache_meta(rest: &[OsString]) -> MetaCmd {
    const USAGE: &str = "usage: zgit --cache [--status | --json | --gc | --warm [DIR...]]";
    match rest.first().map(|a| a.as_encoded_bytes()) {
        None => MetaCmd::Cache(CacheAction::Status { json: false }),
        Some(b"--status") if rest.len() == 1 => MetaCmd::Cache(CacheAction::Status { json: false }),
        Some(b"--json") if rest.len() == 1 => MetaCmd::Cache(CacheAction::Status { json: true }),
        Some(b"--status") if rest.len() == 2 && rest[1].as_encoded_bytes() == b"--json" => {
            MetaCmd::Cache(CacheAction::Status { json: true })
        }
        Some(b"--gc") if rest.len() == 1 => MetaCmd::Cache(CacheAction::Gc),
        Some(b"--warm") if !rest[1..].iter().any(|d| d.as_encoded_bytes().starts_with(b"-")) => {
            MetaCmd::Cache(CacheAction::Warm { dirs: rest[1..].to_vec() })
        }
        _ => MetaCmd::Invalid(USAGE),
    }
}

#[inline]
pub fn slice_os(s: &OsString, start: usize) -> OsString {
    unsafe { OsString::from_encoded_bytes_unchecked(s.as_encoded_bytes()[start..].to_vec()) }
}
