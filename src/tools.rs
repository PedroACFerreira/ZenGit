//! Built-in `--verify`, `--bench`, `--doctor`, `--rebuild-index`, and `--audit-agents` subcommands.

use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::Instant,
};

use crate::{
    auth::fnv1a_128,
    cli::{CacheAction, CommandRoute, ConfigFacts, MetaCmd, MetaTarget, classify_invocation},
    guard::scrub_internal_zgit_env,
    index::{
        FORMAT_VERSION, MappedIndex, RepoContext, WALK_MAGIC, enforce_cache_budget,
        inspect_zgidx_entry, load_or_update_index, set_active_warm_repos,
    },
    odb::{
        ZERO_OID, compute_odb_and_shallow_fingerprints, hex_oid, inspect_commit_graph_chain,
        inspect_commit_graph_file, inspect_pack_store,
    },
    sys::{
        atomic_replace_file, atomic_write_private, cache_root_dir, create_private_dir_all,
        heal_cache_permissions, is_removable_mount_path, open_private_ro, open_private_rw,
        user_home_dir,
    },
    wrapper::is_zgit_shim_binary,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! println {
    () => {{ let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), b"\n"); }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = std::writeln!(&mut std::io::stdout().lock(), $($arg)*);
    }};
}

macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = std::writeln!(&mut std::io::stderr().lock(), $($arg)*);
    }};
}

pub fn run_meta(cmd: MetaCmd, git_bin: &Path) -> i32 {
    match cmd {
        MetaCmd::Version => {
            let mut c = Command::new(git_bin);
            scrub_internal_zgit_env(&mut c);
            let git_ver = c
                .arg("--version")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|| "git (unknown)".to_string());
            println!(
                "zgit {VERSION} (wrapping {git_ver} at {})",
                git_bin.display()
            );
            0
        }
        MetaCmd::Help => {
            println!(
                "\
zgit {VERSION} — Drop-in `git` accelerator & hang guard

USAGE:
  zgit <any git arguments...>        Transparently accelerates `git log -S` / `git log -G`
                                     with 100% byte-for-byte stock `git` output parity.
  ln -s $(which zgit) ~/.local/bin/git   Zero-habit-change drop-in mode for shells & AI agents.

ZGIT COMMANDS:
  zgit --verify <git args...>        Prove byte-for-byte stdout, stderr, & status parity vs stock `git`
  zgit --bench [--json] [--min-speedup <X>] [REPO_DIR]
                                     Interleaved ABBA benchmark + RSS & parity gate vs stock `git`
  zgit --doctor                      Inspect repo index, commit-graph Bloom status, & agent setup
  zgit --rebuild-index               Force-rebuild the external `ZGITIDX1` cache for this repo
  zgit --cache [--status|--gc|--warm [DIR]|--json]
                                     Inspect, prune, or batch-warm `ZGITIDX1` repository indexes
  zgit --audit-agents [--fix]        Check whether `~/.local/bin/git` routes agents through `zgit`
  zgit --stats [--enable|--disable|--reset|--json]
                                     Inspect or toggle local-only usage metrics (off by default)
  zgit --zgit-version                Print `zgit` and wrapped stock `git` versions

ENVIRONMENT:
  ZGIT_BYPASS=1                      Bypass acceleration & supervision (`exec` stock `git` directly)
  ZGIT_CACHE_MAX_MB=<MiB>            Cap per-user index cache budget (default: `512`)"
            );
            0
        }
        MetaCmd::Doctor(t) => run_doctor(git_bin, &t),
        MetaCmd::RebuildIndex(t) => run_rebuild_index(git_bin, &t),
        MetaCmd::Bench(t) => run_bench(git_bin, &t),
        MetaCmd::Verify { git_args } => run_verify(git_bin, &git_args),
        MetaCmd::AuditAgents { fix } => run_audit_agents(git_bin, fix),
        MetaCmd::Stats(act) => crate::stats::run_stats_cli(act),
        MetaCmd::Cache(act) => run_cache_cmd(git_bin, act),
        MetaCmd::Invalid(usage) => {
            eprintln!("zgit: invalid arguments\n{usage}");
            2
        }
    }
}

static RECORDED_ROUTE_KIND: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

#[inline]
pub(crate) fn set_recorded_route_kind(kind: u16) {
    RECORDED_ROUTE_KIND.store(kind, std::sync::atomic::Ordering::Relaxed);
}

#[inline]
pub(crate) fn get_recorded_route_kind() -> u16 {
    RECORDED_ROUTE_KIND.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn report_executed_route(label: &str) {
    let kind = if label.starts_with("accelerated-log") {
        if get_recorded_route_kind() == crate::stats::ROUTE_ZERO_HIT_FAST {
            crate::stats::ROUTE_ZERO_HIT_FAST
        } else {
            crate::stats::ROUTE_ACCEL_LOG
        }
    } else if label.starts_with("singleflight") {
        crate::stats::ROUTE_SF_LEADER
    } else if label.starts_with("guarded-passthrough") {
        crate::stats::ROUTE_GUARDED_FALLBACK
    } else {
        0
    };
    if kind != 0 {
        set_recorded_route_kind(kind);
    }
    if let Some(path) = env::var_os("ZGIT_REPORT_ROUTE_FILE") {
        let _ = atomic_write_private(Path::new(&path), "route", label.as_bytes(), false);
    }
}

fn run_doctor(git_bin: &Path, t: &MetaTarget) -> i32 {
    println!(
        "zgit {VERSION} doctor\n  stock git binary : {}",
        git_bin.display()
    );
    if let Some(root) = cache_root_dir() {
        println!(
            "  cache directory  : {} (external; never touches .git)",
            root.display()
        );
    }
    let Some(repo) = RepoContext::resolve(
        git_bin,
        &t.global_args,
        &t.cwd_override,
        t.git_dir_override.as_ref(),
        &t.cli_cfg,
    ) else {
        println!(
            "  repository       : not inside a Git repository (or custom GIT_COMMON_DIR/ceiling active)"
        );
        for line in crate::companions::collect_doctor_companion_lines(None, false) {
            println!("{line}");
        }
        return 0;
    };
    let is_bare = repo.worktree_root.is_none();
    println!("  git common dir   : {}", repo.common_git_dir.display());
    if repo.cfg.passthrough_only {
        println!(
            "  HEAD commit      : delegated to stock git (SHA-256, `log.follow`, or `diff.external` active)"
        );
        println!("  mode             : passthrough-only");
        for line in crate::companions::collect_doctor_companion_lines(
            repo.worktree_root.as_deref(),
            is_bare,
        ) {
            println!("{line}");
        }
        return 0;
    }
    match repo.head_oid {
        Some(head) if head != ZERO_OID => println!("  HEAD commit      : {}", hex_oid(&head)),
        _ => println!("  HEAD commit      : unborn branch (no commits yet)"),
    }

    if let Some(cp) = repo.cache_path() {
        heal_cache_permissions(&cp);
        if let Some(wp) = repo.worktree_walk_path() {
            heal_cache_permissions(&wp);
        }
        let cur_fps = compute_odb_and_shallow_fingerprints(&repo.common_git_dir);
        match MappedIndex::open(&cp).filter(|m| m.verify_words()) {
            Some(idx) => {
                let (sat, mrg) = idx.saturated_and_merge_counts();
                let current = cur_fps
                    .is_some_and(|(fp, sh)| idx.cg_fp == fp && idx.shallow_fp == sh)
                    && repo
                        .head_oid
                        .is_some_and(|h| idx.has_current_walk(&repo, &h));
                println!(
                    "  ZGITIDX1 index   : {} commits ({sat} saturated, {mrg} merges), {:.2} MiB ({})",
                    idx.num_commits(),
                    idx.file_len() as f64 / (1024.0 * 1024.0),
                    if current {
                        "warm & current (full-body checksum verified)"
                    } else {
                        "stale (rebuilds/syncs automatically on next query)"
                    }
                );
            }
            None => println!(
                "  ZGITIDX1 index   : not built or invalid (rebuilds automatically on next `log -S`/`-G`)"
            ),
        }
    }

    let cg_single = repo.common_git_dir.join("objects/info/commit-graph");
    let cg_chain = repo
        .common_git_dir
        .join("objects/info/commit-graphs/commit-graph-chain");
    if cg_chain.is_file() {
        match inspect_commit_graph_chain(&repo.common_git_dir) {
            Some((true, n)) => println!(
                "  commit-graph     : valid split chain ({n} layers, SHA-1 verified) + changed-path Bloom filters"
            ),
            Some((false, n)) => println!(
                "  commit-graph     : valid split chain ({n} layers, SHA-1 verified), WITHOUT changed-path Bloom filters"
            ),
            None => println!(
                "  commit-graph     : CORRUPT split chain (`git commit-graph write --reachable --changed-paths` recommended; zgit safely bypasses it)"
            ),
        }
    } else if cg_single.is_file() {
        match inspect_commit_graph_file(&cg_single) {
            Some(true) => println!(
                "  commit-graph     : valid SHA-1 + changed-path Bloom filters (optimal for `blame`)"
            ),
            Some(false) => println!(
                "  commit-graph     : valid SHA-1, WITHOUT changed-path Bloom filters (`git commit-graph write --reachable --changed-paths` recommended)"
            ),
            None => println!(
                "  commit-graph     : CORRUPT or unsupported (`git commit-graph write --reachable --changed-paths` recommended; zgit safely bypasses it)"
            ),
        }
    } else {
        println!(
            "  commit-graph     : missing (`git commit-graph write --reachable --changed-paths` speeds up `git blame` up to 20x)"
        );
    }

    let (valid_packs, midx_status) = inspect_pack_store(&repo.common_git_dir);
    match midx_status {
        Some((true, true)) => println!(
            "  pack store       : {valid_packs} packfile(s) + valid multi-pack-index (SHA-1 verified)"
        ),
        Some((true, false)) => println!(
            "  pack store       : {valid_packs} packfile(s) + valid chained multi-pack-index (SHA-1 verified; per-pack indexes active)"
        ),
        Some((false, _)) => println!(
            "  pack store       : {valid_packs} packfile(s), CORRUPT multi-pack-index (`git multi-pack-index write` recommended)"
        ),
        None => println!("  pack store       : {valid_packs} packfile(s)"),
    }

    let astextplain_active = repo.has_live_astextplain_attr()
        || (repo.cfg.has_astextplain_textconv
            && repo.open_any_valid_index(git_bin).is_some_and(|m| {
                (m.repo_flags & crate::index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN) != 0
            }));
    let mode = if repo.cfg.index_off || repo.cfg.has_textconv_driver || astextplain_active {
        "parallel multi-core verify (`textconv`/grafts/replace active)"
    } else {
        "7-domain Bloom + DAG `ZGITIDX1` + stock `git` renderer active"
    };
    println!("  mode             : {mode}");
    for line in
        crate::companions::collect_doctor_companion_lines(repo.worktree_root.as_deref(), is_bare)
    {
        println!("{line}");
    }
    0
}

fn run_rebuild_index(git_bin: &Path, t: &MetaTarget) -> i32 {
    let Some(repo) = RepoContext::resolve(
        git_bin,
        &t.global_args,
        &t.cwd_override,
        t.git_dir_override.as_ref(),
        &t.cli_cfg,
    ) else {
        eprintln!("zgit: not inside a standard Git repository");
        return 1;
    };
    if repo.cfg.passthrough_only {
        println!(
            "Repository uses SHA-256, partial clone, or custom diff drivers; ZGITIDX1 index is not used."
        );
        return 0;
    }
    if repo.cfg.index_off {
        println!(
            "Repository has grafts, replace refs, or custom object directories; ZGITIDX1 index is not used."
        );
        return 0;
    }
    if repo.head_oid.is_none_or(|h| h == ZERO_OID) {
        println!("HEAD has no commits yet; skipping index build.");
        return 0;
    }
    let t0 = Instant::now();
    let force_rebuild = std::env::var_os("ZGIT_AUTOWARM_CHILD").is_none();
    let Some(idx) = load_or_update_index(git_bin, &repo, &t.global_args, force_rebuild) else {
        eprintln!("zgit: failed to build ZGITIDX1 index");
        return 1;
    };
    let rebuild_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let zrg_note = if force_rebuild
        && let Some(wt) = repo.worktree_root.as_ref()
        && crate::companions::cowarm_zengrep_repos(std::slice::from_ref(wt)).is_some_and(|n| n > 0)
    {
        " (+ ZenGrep .zidx warmed)"
    } else {
        ""
    };
    println!(
        "Rebuilt ZGITIDX1: {} commits indexed in {rebuild_ms:.1} ms ({:.2} MiB){zrg_note}",
        idx.num_commits(),
        idx.file_len() as f64 / (1024.0 * 1024.0)
    );
    0
}

fn status_tuple(s: ExitStatus) -> (Option<i32>, Option<i32>) {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        (s.code(), s.signal())
    }
    #[cfg(not(unix))]
    {
        (s.code(), None)
    }
}

struct SubprocRun {
    output: std::process::Output,
    elapsed_ms: f64,
    peak_rss_kib: Option<u64>,
}

fn run_clean_subproc_with_rss(
    bin: &Path,
    args: &[OsString],
    git_bin_env: Option<&Path>,
    route_file: Option<&Path>,
) -> Option<SubprocRun> {
    let mut cmd = Command::new(bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.env("GIT_PAGER", "cat")
        .env("ZGIT_NO_STATS", "1")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(gb) = git_bin_env {
        // When spawning `self_exe` (`zgit`), clear `ZGIT_SEEN_BINS` so child `zgit` exercises `gb` directly.
        cmd.env_remove("ZGIT_SEEN_BINS");
        cmd.env("ZGIT_GIT_BIN", gb);
    }
    if let Some(rf) = route_file {
        cmd.env("ZGIT_REPORT_ROUTE_FILE", rf);
    }
    let t0 = Instant::now();
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::process::ExitStatusExt as _;
        let mut child = cmd.spawn().ok()?;
        let pid = child.id() as libc::pid_t;
        let mut out_pipe = child.stdout.take()?;
        let mut err_pipe = child.stderr.take()?;
        drop(child.stdin.take());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        std::thread::scope(|s| {
            let h_err = s.spawn(|| {
                let mut v = Vec::new();
                let _ = err_pipe.read_to_end(&mut v);
                v
            });
            let _ = out_pipe.read_to_end(&mut stdout);
            stderr = h_err.join().unwrap_or_default();
        });
        let mut raw_status: libc::c_int = 0;
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = loop {
            let r = unsafe { libc::wait4(pid, &mut raw_status, 0, &mut ru) };
            if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };
        std::mem::forget(child);
        if rc < 0 {
            return None;
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        #[cfg(target_os = "macos")]
        let rss_kib = (ru.ru_maxrss.max(0) as u64) / 1024;
        #[cfg(not(target_os = "macos"))]
        let rss_kib = ru.ru_maxrss.max(0) as u64;
        Some(SubprocRun {
            output: std::process::Output {
                status: ExitStatus::from_raw(raw_status),
                stdout,
                stderr,
            },
            elapsed_ms,
            peak_rss_kib: Some(rss_kib),
        })
    }
    #[cfg(not(unix))]
    {
        let out = cmd.output().ok()?;
        Some(SubprocRun {
            output: out,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            peak_rss_kib: None,
        })
    }
}

fn run_clean_subproc(
    bin: &Path,
    args: &[OsString],
    git_bin_env: Option<&Path>,
    route_file: Option<&Path>,
) -> Option<(std::process::Output, f64)> {
    run_clean_subproc_with_rss(bin, args, git_bin_env, route_file).map(|r| (r.output, r.elapsed_ms))
}

fn run_verify(git_bin: &Path, git_args: &[OsString]) -> i32 {
    if git_args.is_empty() {
        eprintln!("usage: zgit --verify <git arguments...>");
        return 2;
    }
    if matches!(
        classify_invocation(git_args, false),
        CommandRoute::ZgitMeta(_)
    ) {
        eprintln!("zgit: --verify expects standard git arguments, not zgit meta-flags");
        return 2;
    }
    if matches!(
        classify_invocation(git_args, false),
        CommandRoute::DirectExec
    ) {
        eprintln!(
            "zgit: --verify runs the command twice, so it only accepts read-only commands (log, diff, show, status, blame, ...)"
        );
        return 2;
    }
    let Ok(self_exe) = env::current_exe() else {
        return 1;
    };

    let route_file = cache_root_dir().and_then(|d| {
        create_private_dir_all(&d).ok()?;
        let p = d.join(format!("verify.route.tmp.{}", std::process::id()));
        open_private_rw(&p, true).ok()?;
        Some(p)
    });

    let Some((s_out, d_git_ms)) = run_clean_subproc(git_bin, git_args, None, None) else {
        if let Some(ref rf) = route_file {
            let _ = fs::remove_file(rf);
        }
        return 1;
    };
    let Some((z_out, d_zgit_ms)) =
        run_clean_subproc(&self_exe, git_args, Some(git_bin), route_file.as_deref())
    else {
        if let Some(ref rf) = route_file {
            let _ = fs::remove_file(rf);
        }
        return 1;
    };

    let route = route_file
        .as_ref()
        .and_then(|rf| {
            let s = fs::read_to_string(rf).ok();
            let _ = fs::remove_file(rf);
            s.filter(|x| !x.trim().is_empty())
        })
        .unwrap_or_else(|| "unreported (early-exit)".to_string());

    let (s_st, z_st) = (status_tuple(s_out.status), status_tuple(z_out.status));
    let (s_hash, z_hash) = (fnv1a_128(&s_out.stdout), fnv1a_128(&z_out.stdout));
    if s_st == z_st && s_out.stdout == z_out.stdout && s_out.stderr == z_out.stderr {
        println!(
            "PASS [{route}] byte-identical ({} B stdout, {} B stderr, hash {:032x}, status {s_st:?}) | git: {d_git_ms:.2} ms vs zgit: {d_zgit_ms:.2} ms ({:.1}x)",
            s_out.stdout.len(),
            s_out.stderr.len(),
            s_hash,
            d_git_ms / d_zgit_ms.max(0.001)
        );
        0
    } else {
        eprintln!(
            "FAIL [{route}] parity mismatch!\n  stock git: status={s_st:?}, stdout={} B, stderr={} B, hash={s_hash:032x}\n  zgit     : status={z_st:?}, stdout={} B, stderr={} B, hash={z_hash:032x}",
            s_out.stdout.len(),
            s_out.stderr.len(),
            z_out.stdout.len(),
            z_out.stderr.len()
        );
        1
    }
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run_bench(git_bin: &Path, t: &MetaTarget) -> i32 {
    let global_prefix = &t.global_args;
    let Some(repo) = RepoContext::resolve(
        git_bin,
        global_prefix,
        &t.cwd_override,
        t.git_dir_override.as_ref(),
        &t.cli_cfg,
    ) else {
        eprintln!("zgit: target is not a Git repository");
        return 1;
    };
    let Ok(self_exe) = env::current_exe() else {
        return 1;
    };

    if repo.cfg.passthrough_only || repo.cfg.index_off {
        if t.bench_json {
            println!(
                "{{\"skipped\":true,\"reason\":\"passthrough_only_or_index_off\",\"repo\":\"{}\"}}",
                json_escape_str(&repo.common_git_dir.display().to_string())
            );
        } else {
            println!(
                "ZGITIDX1 index is not used in this repository (partial clone, grafted, replaced, custom ODB, or SHA-256); nothing to benchmark."
            );
        }
        return 0;
    }
    if !t.bench_json {
        println!("Benchmarking repo: {}", repo.common_git_dir.display());
    }
    let t_build = Instant::now();
    let Some(idx) = load_or_update_index(git_bin, &repo, global_prefix, true) else {
        eprintln!("zgit: index build failed (or repository has no commits)");
        return 1;
    };
    let cold_build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    if !t.bench_json {
        println!(
            "Cold ZGITIDX1 build: {} commits in {cold_build_ms:.1} ms ({:.2} MiB)\n",
            idx.num_commits(),
            idx.file_len() as f64 / (1024.0 * 1024.0)
        );
    }

    let sample_tok = {
        let mut probe_args = global_prefix.clone();
        probe_args.extend(
            ["log", "-n", "15", "-p", "--format="]
                .into_iter()
                .map(OsString::from),
        );
        let found = run_clean_subproc(git_bin, &probe_args, None, None).and_then(|(out, _)| {
            for line in out.stdout.split(|&b| b == b'\n') {
                if !line.starts_with(b"+") || line.starts_with(b"+++") {
                    continue;
                }
                let mut s = &line[1..];
                while let Some(pos) = s.iter().position(|b| b.is_ascii_alphabetic() || *b == b'_') {
                    s = &s[pos..];
                    let len = s
                        .iter()
                        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                        .count();
                    let tok = &s[..len];
                    if (6..=24).contains(&len)
                        && !matches!(
                            tok,
                            b"return"
                                | b"import"
                                | b"public"
                                | b"static"
                                | b"struct"
                                | b"string"
                                | b"String"
                        )
                        && let Ok(ts) = std::str::from_utf8(tok)
                    {
                        return Some(ts.to_string());
                    }
                    s = &s[len..];
                }
            }
            None
        });
        found.unwrap_or_else(|| "Command::new".to_string())
    };
    let rx_tok = format!("{sample_tok}[A-Za-z0-9_]*");
    let mut cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "0-hit missing symbol (-S)",
            vec![
                "log",
                "--oneline",
                "-S",
                "__zgit_never_exists_sentinel_99__",
            ],
        ),
        (
            "Exact symbol (-S --oneline)",
            vec!["log", "--oneline", "-S", sample_tok.as_str()],
        ),
        (
            "First match (-n 1 -S)",
            vec!["log", "-n", "1", "--oneline", "-S", sample_tok.as_str()],
        ),
        (
            "Patch history (-S -p)",
            vec!["log", "-p", "-S", sample_tok.as_str()],
        ),
        (
            "Regex hunk search (-G)",
            vec!["log", "--oneline", "-G", rx_tok.as_str()],
        ),
        (
            "Commit count (rev-list)",
            vec!["rev-list", "--count", "HEAD"],
        ),
    ];
    if idx.num_commits() >= 2 {
        cases.push((
            "Changed files (--name-only)",
            vec!["diff", "--no-renames", "--name-only", "HEAD~1", "HEAD"],
        ));
    }

    if !t.bench_json {
        println!(
            "{:<30} {:>10} {:>10} {:>8} {:>10}   Parity (ABBAx3)\n{}",
            "Query",
            "git (ms)",
            "zgit (ms)",
            "Speedup",
            "RSS (MiB)",
            "-".repeat(90)
        );
    }
    let mut speedups = Vec::with_capacity(cases.len());
    let mut json_cases = Vec::with_capacity(cases.len());

    for (label, q_args) in cases {
        let mut full_args = global_prefix.clone();
        full_args.extend(q_args.iter().map(OsString::from));

        // 1 untimed warmup pair (still verified byte-for-byte!) so page cache is fair before ABBA.
        let Some(w_git) = run_clean_subproc_with_rss(git_bin, &full_args, None, None) else {
            return 1;
        };
        let Some(w_zgit) = run_clean_subproc_with_rss(&self_exe, &full_args, Some(git_bin), None)
        else {
            return 1;
        };
        if status_tuple(w_git.output.status) != status_tuple(w_zgit.output.status)
            || w_git.output.stdout != w_zgit.output.stdout
            || w_git.output.stderr != w_zgit.output.stderr
        {
            eprintln!("PARITY FAILURE on warmup benchmark query `{label}`!");
            return 1;
        }
        let ref_status = status_tuple(w_git.output.status);
        let ref_stdout = w_git.output.stdout;
        let ref_stderr = w_git.output.stderr;

        // 3 interleaved ABBA rounds (`git -> zgit -> zgit -> git` = 6 samples each) to cancel
        // CPU thermal throttling, frequency scaling, and background scheduling drift.
        const ROUNDS: usize = 3;
        let mut g_times = [0.0f64; ROUNDS * 2];
        let mut z_times = [0.0f64; ROUNDS * 2];
        let mut g_rss_max: Option<u64> = w_git.peak_rss_kib;
        let mut z_rss_max: Option<u64> = w_zgit.peak_rss_kib;

        for r in 0..ROUNDS {
            let Some(a1) = run_clean_subproc_with_rss(git_bin, &full_args, None, None) else {
                return 1;
            };
            let Some(b1) = run_clean_subproc_with_rss(&self_exe, &full_args, Some(git_bin), None)
            else {
                return 1;
            };
            let Some(b2) = run_clean_subproc_with_rss(&self_exe, &full_args, Some(git_bin), None)
            else {
                return 1;
            };
            let Some(a2) = run_clean_subproc_with_rss(git_bin, &full_args, None, None) else {
                return 1;
            };
            for sample in [&a1, &b1, &b2, &a2] {
                if status_tuple(sample.output.status) != ref_status
                    || sample.output.stdout != ref_stdout
                    || sample.output.stderr != ref_stderr
                {
                    eprintln!("PARITY FAILURE on ABBA benchmark query `{label}` (round {r})!");
                    return 1;
                }
            }
            g_times[r * 2] = a1.elapsed_ms;
            g_times[r * 2 + 1] = a2.elapsed_ms;
            z_times[r * 2] = b1.elapsed_ms;
            z_times[r * 2 + 1] = b2.elapsed_ms;
            if let Some(kib) = a1.peak_rss_kib.into_iter().chain(a2.peak_rss_kib).max() {
                g_rss_max = Some(g_rss_max.map_or(kib, |m| m.max(kib)));
            }
            if let Some(kib) = b1.peak_rss_kib.into_iter().chain(b2.peak_rss_kib).max() {
                z_rss_max = Some(z_rss_max.map_or(kib, |m| m.max(kib)));
            }
        }
        g_times.sort_by(f64::total_cmp);
        z_times.sort_by(f64::total_cmp);
        let g_med = 0.5 * (g_times[2] + g_times[3]);
        let z_med = 0.5 * (z_times[2] + z_times[3]);
        let g_iqr = g_times[4] - g_times[1];
        let z_iqr = z_times[4] - z_times[1];
        let sp = g_med / z_med.max(0.01);
        speedups.push(sp);

        if t.bench_json {
            let g_rss_json = g_rss_max
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            let z_rss_json = z_rss_max
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            json_cases.push(format!(
                "{{\"query\":\"{}\",\"git_median_ms\":{g_med:.3},\"git_iqr_ms\":{g_iqr:.3},\"zgit_median_ms\":{z_med:.3},\"zgit_iqr_ms\":{z_iqr:.3},\"speedup\":{sp:.3},\"git_peak_rss_kib\":{g_rss_json},\"zgit_peak_rss_kib\":{z_rss_json},\"stdout_bytes\":{},\"abba_samples\":6,\"parity_exact\":true}}",
                json_escape_str(label),
                ref_stdout.len()
            ));
        } else {
            let rss_col = match z_rss_max {
                Some(kib) => format!("{:>9.1}", kib as f64 / 1024.0),
                None => "      n/a".to_string(),
            };
            println!(
                "{:<30} {:>10.2} {:>10.2} {:>7.1}x {rss_col}   EXACT ({} B)",
                label,
                g_med,
                z_med,
                sp,
                ref_stdout.len()
            );
        }
    }

    let geomean_speedup = speedups
        .iter()
        .map(|s| s.max(1e-6).ln())
        .sum::<f64>()
        .mul_add(1.0 / (speedups.len().max(1) as f64), 0.0)
        .exp();
    let gate_ok = t
        .bench_min_speedup
        .is_none_or(|min_s| geomean_speedup >= min_s);

    let total_parity_runs = speedups.len() * 7;
    if t.bench_json {
        let min_json = t
            .bench_min_speedup
            .map(|m| format!("{m:.3}"))
            .unwrap_or_else(|| "null".to_string());
        println!(
            "{{\"repo\":\"{}\",\"commits\":{},\"index_bytes\":{},\"cold_build_ms\":{cold_build_ms:.3},\"protocol\":\"ABBAx3\",\"geomean_speedup\":{geomean_speedup:.3},\"min_speedup_gate\":{min_json},\"gate_passed\":{gate_ok},\"parity_exact\":true,\"cases\":[{}]}}",
            json_escape_str(&repo.common_git_dir.display().to_string()),
            idx.num_commits(),
            idx.file_len(),
            json_cases.join(",")
        );
    } else {
        println!(
            "{}\nGeometric-mean ABBA speedup: {geomean_speedup:.2}x ({total_parity_runs}/{total_parity_runs} runs byte-identical)",
            "-".repeat(90)
        );
    }
    if let Some(min_s) = t.bench_min_speedup
        && !gate_ok
    {
        eprintln!(
            "zgit: ABBA benchmark gate FAILED: geomean speedup {geomean_speedup:.2}x < required {min_s:.2}x"
        );
        return 1;
    }
    0
}

fn create_file_symlink(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::symlink(src, dst);
    #[cfg(windows)]
    return std::os::windows::fs::symlink_file(src, dst);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (src, dst);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks unsupported",
        ))
    }
}

fn link_or_copy_shim(src: &Path, dst: &Path) -> std::io::Result<&'static str> {
    match create_file_symlink(src, dst) {
        Ok(()) => Ok("symlink"),
        #[cfg(not(windows))]
        Err(e) => Err(e),
        #[cfg(windows)]
        Err(_) => {
            if fs::hard_link(src, dst).is_ok() {
                return Ok("hardlink");
            }
            fs::copy(src, dst)?;
            Ok("copy")
        }
    }
}

fn is_any_zgit_shim(p: &Path) -> bool {
    if let Ok(target) = fs::read_link(p)
        && let Some(fname) = target.file_name()
        && (fname.eq_ignore_ascii_case("zgit") || fname.eq_ignore_ascii_case("zgit.exe"))
    {
        return true;
    }
    is_zgit_shim_binary(p)
}

fn is_active_zgit_shim(shim: &Path, self_exe: &Path) -> bool {
    #[cfg(not(windows))]
    {
        fs::canonicalize(shim).is_ok_and(|t| t == self_exe)
    }
    #[cfg(windows)]
    {
        fs::canonicalize(shim).is_ok_and(|t| t == self_exe)
            || (matches!((fs::metadata(shim), fs::metadata(self_exe)), (Ok(m1), Ok(m2)) if m1.len() == m2.len())
                && is_any_zgit_shim(shim))
    }
}

fn run_audit_agents(git_bin: &Path, fix: bool) -> i32 {
    let Ok(self_exe) = env::current_exe().and_then(fs::canonicalize) else {
        return 1;
    };
    let local_bin = if let Some(custom) = env::var_os("ZGIT_INSTALL_DIR").filter(|v| !v.is_empty())
    {
        let p = PathBuf::from(custom);
        if !p.is_absolute() {
            eprintln!("zgit: ZGIT_INSTALL_DIR must be an absolute path");
            return 1;
        }
        p
    } else if let Some(home) = user_home_dir() {
        home.join(".local/bin")
    } else {
        eprintln!("zgit: HOME is not set; cannot locate ~/.local/bin");
        return 1;
    };
    let bin_label = local_bin.display();
    let (git_name, zgit_name) = if cfg!(windows) {
        ("git.exe", "zgit.exe")
    } else {
        ("git", "zgit")
    };
    let (git_shim, zgit_link) = (local_bin.join(git_name), local_bin.join(zgit_name));

    let stock_dir = git_bin.parent();
    let canon_local = fs::canonicalize(&local_bin).unwrap_or_else(|_| local_bin.clone());
    let canon_stock = stock_dir.map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()));
    let local_bin_ahead = env::var_os("PATH").is_some_and(|p| {
        let mut saw_local = false;
        for dir in env::split_paths(&p) {
            let cdir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if dir == local_bin || cdir == canon_local {
                saw_local = true;
                break;
            }
            if canon_stock.as_deref() == Some(cdir.as_path()) || dir.join(git_name).is_file() {
                return false;
            }
        }
        saw_local
    });
    let shim_active = is_active_zgit_shim(&git_shim, &self_exe);

    println!(
        "zgit agent & PATH audit:\n  zgit binary          : {}",
        self_exe.display()
    );
    println!(
        "  {bin_label}/{git_name:<7} : {}",
        if shim_active {
            "ACTIVE -> routes to zgit"
        } else {
            "not linked to zgit"
        }
    );
    println!(
        "  bin dir in PATH      : {}",
        if local_bin_ahead {
            "ACTIVE -> precedes stock git in PATH (Claude Code, Codex, Cursor, Grok CLI, OpenCode, & shells inherit zgit)"
        } else {
            "not ahead of stock git in PATH (prepend bin dir to PATH for zero-config agent acceleration)"
        }
    );

    if fix && !shim_active {
        if fs::create_dir_all(&local_bin).is_err() {
            return 1;
        }
        let Ok(bin_meta) = fs::symlink_metadata(&local_bin) else {
            return 1;
        };
        if bin_meta.file_type().is_symlink() {
            eprintln!(
                "zgit: refusing to write shim into symlinked directory {}",
                local_bin.display()
            );
            return 1;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if bin_meta.uid() != crate::sys::euid() {
                eprintln!(
                    "zgit: refusing to write shim into directory owned by another user: {}",
                    local_bin.display()
                );
                return 1;
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let staged = local_bin.join(format!(".git.zgit-stage.{}.{nonce:x}", std::process::id()));
        let _ = fs::remove_file(&staged);
        let shim_kind = match link_or_copy_shim(&self_exe, &staged) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("zgit: failed to stage shim {}: {e}", git_shim.display());
                return 1;
            }
        };
        if let Ok(meta) = git_shim.symlink_metadata()
            && !is_any_zgit_shim(&git_shim)
        {
            let backup = local_bin.join(format!("{git_name}.bak-pre-zgit"));
            if backup.symlink_metadata().is_ok() {
                let _ = fs::rename(
                    &backup,
                    local_bin.join(format!(
                        "{git_name}.bak-pre-zgit.{}.{nonce:x}",
                        std::process::id()
                    )),
                );
            }
            // Copy bytes to backup (never hard-link, so in-place edits cannot mutate the backup)
            // without unlinking `git_shim` first so `rename(staged, git_shim)` swaps atomically!
            let backed = if meta.file_type().is_symlink() {
                fs::read_link(&git_shim).and_then(|tgt| create_file_symlink(&tgt, &backup))
            } else {
                fs::copy(&git_shim, &backup).map(|_| ())
            };
            if let Err(e) = backed {
                let _ = fs::remove_file(&staged);
                eprintln!("zgit: failed to back up {}: {e}", git_shim.display());
                return 1;
            }
            println!(
                "  backed up existing {bin_label}/{git_name} -> {}",
                backup.display()
            );
        }
        if zgit_link.symlink_metadata().is_err() {
            let _ = link_or_copy_shim(&self_exe, &zgit_link);
        }
        if let Err(e) = atomic_replace_file(&staged, &git_shim) {
            let _ = fs::remove_file(&staged);
            eprintln!("zgit: failed to activate shim {}: {e}", git_shim.display());
            return 1;
        }
        println!(
            "  installed {shim_kind:<10} : {} -> {}",
            git_shim.display(),
            self_exe.display()
        );
    } else if !shim_active {
        println!("  to activate          : run `zgit --audit-agents --fix`");
    }
    for line in crate::companions::collect_agent_audit_companion_lines(fix) {
        println!("{line}");
    }
    0
}

fn repo_display_name(common_git_dir: Option<&Path>, fallback_stem: &str) -> String {
    if let Some(gdir) = common_git_dir {
        if gdir.file_name().is_some_and(|n| n == ".git")
            && let Some(parent) = gdir.parent()
            && let Some(name) = parent.file_name()
        {
            return name.to_string_lossy().into_owned();
        }
        if let Some(name) = gdir.file_name() {
            return name.to_string_lossy().into_owned();
        }
    }
    fallback_stem.chars().take(12).collect()
}

fn is_umbrella_system_dir(canon: &Path) -> bool {
    let comps: Vec<_> = canon.components().collect();
    if comps.len() <= 2 {
        return true;
    }
    let s = canon.to_string_lossy();
    matches!(
        s.as_ref(),
        "/tmp" | "/var/tmp" | "/run/media" | "/proc" | "/sys" | "/dev" | "/etc" | "/usr" | "/var"
    ) || (comps.len() <= 4 && comps[1].as_os_str() == "run" && comps[2].as_os_str() == "media")
}

fn discover_git_repos_bounded(base: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if out.len() >= 256 {
        return;
    }
    if base.join(".git").exists() {
        out.push(base.to_path_buf());
        return;
    }
    if depth >= max_depth {
        return;
    }
    let Ok(rd) = fs::read_dir(base) else { return };
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if crate::companions::is_skipped_discovery_dir_name(name.as_encoded_bytes()) {
            continue;
        }
        subdirs.push(entry.path());
    }
    subdirs.sort();
    for d in subdirs {
        discover_git_repos_bounded(&d, depth + 1, max_depth, out);
    }
}

fn run_cache_cmd(git_bin: &Path, action: CacheAction) -> i32 {
    let Some(root) = cache_root_dir() else {
        eprintln!("zgit: cannot resolve cache directory");
        return 1;
    };
    match action {
        CacheAction::Status { json } => {
            let mut indexes = Vec::new();
            let mut walk_count = 0usize;
            let mut sf_count = 0usize;
            let mut total_bytes = 0u64;
            if let Ok(rd) = fs::read_dir(&root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Ok(meta) = entry.metadata() else { continue };
                    if !meta.is_file() {
                        continue;
                    }
                    total_bytes = total_bytes.saturating_add(meta.len());
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                    if ext == "zgidx" {
                        let stem = p
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_string();
                        let info = inspect_zgidx_entry(&p);
                        let repo_exists = info.common_git_dir.as_ref().is_none_or(|g| g.exists());
                        let label = repo_display_name(info.common_git_dir.as_deref(), &stem);
                        indexes.push((label, stem, info, repo_exists));
                    } else if ext == "zgwalk" {
                        walk_count += 1;
                    }
                }
            }
            if let Ok(sfd) = fs::read_dir(root.join("singleflight")) {
                for entry in sfd.flatten() {
                    if let Ok(meta) = entry.metadata()
                        && meta.is_file()
                    {
                        total_bytes = total_bytes.saturating_add(meta.len());
                        if entry.path().extension().and_then(|e| e.to_str()) == Some("flight") {
                            sf_count += 1;
                        }
                    }
                }
            }
            indexes.sort_by(|a, b| {
                b.2.file_bytes
                    .cmp(&a.2.file_bytes)
                    .then_with(|| a.0.cmp(&b.0))
            });

            if json {
                let mut arr = String::from("[");
                for (i, (label, stem, info, repo_exists)) in indexes.iter().enumerate() {
                    if i > 0 {
                        arr.push(',');
                    }
                    use std::fmt::Write as _;
                    let _ = write!(
                        arr,
                        "{{\"repo\":\"{}\",\"id\":\"{}\",\"valid\":{},\"repo_exists\":{},\"version\":{},\"commits\":{},\"merges\":{},\"saturated\":{},\"bytes\":{}}}",
                        crate::stats::json_escape_str(label),
                        crate::stats::json_escape_str(stem),
                        info.valid_current,
                        repo_exists,
                        info.version
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "null".to_string()),
                        info.num_commits,
                        info.merges,
                        info.saturated,
                        info.file_bytes,
                    );
                }
                arr.push(']');
                println!(
                    "{{\"cache_dir\":\"{}\",\"format_version\":{FORMAT_VERSION},\"index_count\":{},\"worktree_sidecars\":{walk_count},\"singleflight_slots\":{sf_count},\"total_bytes\":{total_bytes},\"indexes\":{arr}}}",
                    crate::stats::json_escape_str(&root.to_string_lossy()),
                    indexes.len(),
                );
                return 0;
            }

            println!(
                "zgit cache status (format v{FORMAT_VERSION}, dir: {})",
                root.display()
            );
            println!(
                "  total footprint : {:.2} MiB ({} repo index(es), {walk_count} worktree sidecar(s), {sf_count} singleflight slot(s))",
                total_bytes as f64 / (1024.0 * 1024.0),
                indexes.len(),
            );
            for (label, _, info, repo_exists) in &indexes {
                let state = if !info.valid_current {
                    match info.version {
                        Some(v) => format!("stale-format-v{v}"),
                        None => "invalid".to_string(),
                    }
                } else if !repo_exists {
                    "orphaned-repo".to_string()
                } else {
                    format!("v{FORMAT_VERSION} ok")
                };
                println!(
                    "    {:<22} {:>7} commits ({:>4} merges)  {:>6.2} MiB  [{}]",
                    label,
                    info.num_commits,
                    info.merges,
                    info.file_bytes as f64 / (1024.0 * 1024.0),
                    state,
                );
            }
            0
        }
        CacheAction::Gc => {
            let mut removed_files = 0usize;
            let mut reclaimed_bytes = 0u64;
            let now = std::time::SystemTime::now();
            if let Ok(rd) = fs::read_dir(&root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Ok(meta) = entry.metadata() else { continue };
                    if !meta.is_file() {
                        continue;
                    }
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                    let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if ext == "zgidx" {
                        let info = inspect_zgidx_entry(&p);
                        let dead_repo = info
                            .common_git_dir
                            .as_ref()
                            .is_some_and(|g| !is_removable_mount_path(g) && !g.exists());
                        if !info.valid_current || dead_repo {
                            let lock_sp = p.with_extension("zgidx.lock");
                            let Ok(lf) = open_private_rw(&lock_sp, false) else {
                                continue;
                            };
                            if lf.try_lock().is_err() {
                                continue;
                            }
                            reclaimed_bytes = reclaimed_bytes.saturating_add(meta.len());
                            if fs::remove_file(&p).is_ok() {
                                removed_files += 1;
                            }
                            for sub_ext in ["zgmeta", "zgidx.autowarm"] {
                                let sp = p.with_extension(sub_ext);
                                if let Ok(sm) = fs::metadata(&sp) {
                                    reclaimed_bytes = reclaimed_bytes.saturating_add(sm.len());
                                    if fs::remove_file(&sp).is_ok() {
                                        removed_files += 1;
                                    }
                                }
                            }
                            // Release `lf` without unlinking `lock_sp`: unlinking a held flock file
                            // allows concurrent processes to open+lock a new inode at the same path!
                            drop(lf);
                        }
                    } else {
                        let age_secs = meta
                            .modified()
                            .ok()
                            .and_then(|m| now.duration_since(m).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let is_expired_tmp = (fname.contains(".tmp.")
                            || fname.contains(".retire.")
                            || ext == "autowarm")
                            && age_secs >= 300;
                        let invalid_walk_magic = ext == "zgwalk"
                            && open_private_ro(&p).is_some_and(|mut wf| {
                                let mut m8 = [0u8; 8];
                                std::io::Read::read_exact(&mut wf, &mut m8).is_err()
                                    || &m8 != WALK_MAGIC
                            });
                        let is_expired_walk =
                            (ext == "zgwalk" && age_secs >= 14 * 86_400) || invalid_walk_magic;
                        let is_orphan_sidecar = age_secs >= 300
                            && ext == "zgmeta"
                            && !p.with_extension("zgidx").exists();
                        if is_expired_tmp || is_expired_walk || is_orphan_sidecar {
                            reclaimed_bytes = reclaimed_bytes.saturating_add(meta.len());
                            if fs::remove_file(&p).is_ok() {
                                removed_files += 1;
                            }
                        }
                    }
                }
            }
            if let Ok(sfd) = fs::read_dir(root.join("singleflight")) {
                for entry in sfd.flatten() {
                    let sp = entry.path();
                    let Ok(meta) = entry.metadata() else { continue };
                    if !meta.is_file() {
                        continue;
                    }
                    let sf_ext = sp.extension().and_then(|e| e.to_str()).unwrap_or("");
                    let sf_name = sp.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    let stale = meta
                        .modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .is_some_and(|age| age.as_secs() >= 60);
                    if stale && (sf_ext == "flight" || sf_name.contains(".tmp.")) {
                        reclaimed_bytes = reclaimed_bytes.saturating_add(meta.len());
                        if fs::remove_file(&sp).is_ok() {
                            removed_files += 1;
                        }
                    } else if sf_ext == "lock"
                        && !sf_name.starts_with("slot_")
                        && !sf_name.starts_with("batch_")
                        && sf_name != ".prune.lock"
                        && meta
                            .modified()
                            .ok()
                            .and_then(|m| now.duration_since(m).ok())
                            .is_some_and(|age| age.as_secs() >= 3600)
                        && !sp.with_extension("flight").exists()
                        && let Ok(lf) = open_private_rw(&sp, false)
                        && lf.try_lock().is_ok()
                    {
                        reclaimed_bytes = reclaimed_bytes.saturating_add(meta.len());
                        if fs::remove_file(&sp).is_ok() {
                            removed_files += 1;
                        }
                    }
                }
            }
            let (lru_files, lru_bytes) = enforce_cache_budget(&root);
            removed_files = removed_files.saturating_add(lru_files);
            reclaimed_bytes = reclaimed_bytes.saturating_add(lru_bytes);
            println!(
                "zgit cache gc: removed {removed_files} stale/orphaned file(s), reclaimed {:.2} MiB",
                reclaimed_bytes as f64 / (1024.0 * 1024.0)
            );
            0
        }
        CacheAction::Warm { dirs } => {
            let targets: Vec<PathBuf> = if dirs.is_empty() {
                match env::current_dir() {
                    Ok(c) => vec![c],
                    Err(e) => {
                        eprintln!("zgit: cannot resolve current directory: {e}");
                        return 1;
                    }
                }
            } else {
                dirs.into_iter().map(PathBuf::from).collect()
            };
            let mut shallow_repos = Vec::new();
            let mut deep_repos = Vec::new();
            let mut used_zenfind = false;
            for t in targets {
                let Ok(canon) = fs::canonicalize(&t) else {
                    eprintln!("zgit: skipping missing path {}", t.display());
                    continue;
                };
                if canon.join(".git").exists() {
                    shallow_repos.push(canon);
                    continue;
                }
                if is_umbrella_system_dir(&canon) {
                    eprintln!(
                        "zgit: refusing broad system directory {} (pass a specific workspace folder)",
                        canon.display()
                    );
                    return 2;
                }
                let mut local_shallow = Vec::new();
                discover_git_repos_bounded(&canon, 0, 2, &mut local_shallow);
                shallow_repos.extend(local_shallow);
                let mut local_deep = Vec::new();
                used_zenfind |=
                    crate::companions::discover_git_repos_via_zenfind(&canon, &mut local_deep);
                deep_repos.extend(local_deep);
            }
            shallow_repos.sort();
            shallow_repos.dedup();
            if shallow_repos.len() > 256 {
                shallow_repos.truncate(256);
            }
            deep_repos.sort();
            deep_repos.dedup();
            let mut repos = shallow_repos;
            if repos.len() < 256 && !deep_repos.is_empty() {
                for r in deep_repos {
                    if repos.binary_search(&r).is_err() {
                        repos.push(r);
                    }
                }
                repos.sort();
                repos.dedup();
                repos.truncate(256);
            }
            if repos.is_empty() {
                println!(
                    "zgit cache warm: no Git repositories found ({})",
                    if used_zenfind {
                        "searched via ZenFind + depth <= 2"
                    } else {
                        "searched depth <= 2"
                    }
                );
                return 0;
            }
            let t0 = Instant::now();
            let workers = repos.len().clamp(1, 4);
            let mut slots: Vec<Option<WarmRepoOutcome>> = (0..repos.len()).map(|_| None).collect();
            if workers <= 1 {
                for (i, rdir) in repos.iter().enumerate() {
                    slots[i] = Some(warm_single_repo(git_bin, rdir));
                }
            } else {
                set_active_warm_repos(workers);
                let cursor = std::sync::atomic::AtomicUsize::new(0);
                let out_mtx = std::sync::Mutex::new(&mut slots[..]);
                std::thread::scope(|s| {
                    let mut spawned = 0usize;
                    for _ in 0..workers {
                        let cur_ref = &cursor;
                        let out_ref = &out_mtx;
                        let repos_ref = &repos;
                        if std::thread::Builder::new()
                            .spawn_scoped(s, move || {
                                loop {
                                    let idx =
                                        cur_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    if idx >= repos_ref.len() {
                                        break;
                                    }
                                    let res = warm_single_repo(git_bin, &repos_ref[idx]);
                                    if let Ok(mut g) = out_ref.lock() {
                                        g[idx] = Some(res);
                                    }
                                }
                            })
                            .is_ok()
                        {
                            spawned += 1;
                        }
                    }
                    if spawned == 0
                        && let Ok(mut g) = out_mtx.lock()
                    {
                        set_active_warm_repos(1);
                        for (i, rdir) in repos.iter().enumerate() {
                            g[i] = Some(warm_single_repo(git_bin, rdir));
                        }
                    }
                });
                set_active_warm_repos(1);
            }
            let results: Vec<WarmRepoOutcome> = slots.into_iter().flatten().collect();
            let mut ok_count = 0usize;
            let mut worktree_roots = Vec::with_capacity(results.len());
            for r in &results {
                if let Some(ref wt) = r.worktree_root {
                    worktree_roots.push(wt.clone());
                }
                if let Some((commits, bytes)) = r.indexed {
                    ok_count += 1;
                    println!(
                        "  warmed {:<24} {:>7} commits  {:>6.2} MiB  ({:>6.1} ms)",
                        r.name,
                        commits,
                        bytes as f64 / (1024.0 * 1024.0),
                        r.elapsed_ms,
                    );
                }
            }
            worktree_roots.sort();
            worktree_roots.dedup();
            let zrg_warmed = crate::companions::cowarm_zengrep_repos(&worktree_roots);
            let mut extras = Vec::new();
            if used_zenfind {
                extras.push("ZenFind deep discovery".to_string());
            }
            if let Some(zn) = zrg_warmed.filter(|&n| n > 0) {
                extras.push(format!("{zn} ZenGrep .zidx warmed"));
            }
            let suffix = if extras.is_empty() {
                String::new()
            } else {
                format!(" [{}]", extras.join(" + "))
            };
            println!(
                "zgit cache warm: {ok_count}/{} repo(s) ready in {:.1} ms{suffix}",
                results.len(),
                t0.elapsed().as_secs_f64() * 1000.0,
            );
            0
        }
    }
}

struct WarmRepoOutcome {
    name: String,
    worktree_root: Option<PathBuf>,
    indexed: Option<(usize, u64)>,
    elapsed_ms: f64,
}

fn warm_single_repo(git_bin: &Path, rdir: &Path) -> WarmRepoOutcome {
    let t0 = Instant::now();
    let name = rdir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| rdir.display().to_string());
    let cwd_ov = vec![rdir.as_os_str().to_os_string()];
    let cfg = ConfigFacts::default();
    let Some(repo) = RepoContext::resolve(git_bin, &[], &cwd_ov, None, &cfg) else {
        return WarmRepoOutcome {
            name,
            worktree_root: None,
            indexed: None,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        };
    };
    let worktree_root = repo.worktree_root.clone();
    if repo.cfg.passthrough_only
        || repo.cfg.index_off
        || repo.head_oid.is_none_or(|h| h == ZERO_OID)
    {
        return WarmRepoOutcome {
            name,
            worktree_root,
            indexed: None,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        };
    }
    let indexed = load_or_update_index(git_bin, &repo, &[], false)
        .map(|idx| (idx.num_commits(), idx.file_len() as u64));
    WarmRepoOutcome {
        name,
        worktree_root,
        indexed,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}
