//! Built-in `--verify`, `--bench`, `--doctor`, `--rebuild-index`, and `--audit-agents` subcommands.

use crate::{
    cli::{CacheAction, CommandRoute, ConfigFacts, MetaCmd, MetaTarget, classify_invocation},
    index::{
        FORMAT_VERSION, MappedIndex, RepoContext, WALK_MAGIC, enforce_cache_budget,
        inspect_zgidx_entry, load_or_update_index, set_active_warm_repos,
    },
    odb::{
        ZERO_OID, compute_odb_and_shallow_fingerprints, hex_oid, inspect_commit_graph_chain,
        inspect_commit_graph_file, inspect_pack_store,
    },
    stats::json_escape_str,
    sys::{
        atomic_replace_file, atomic_write_private, cache_root_dir, create_private_dir_all,
        heal_cache_permissions, is_removable_mount_path, open_private_ro, open_private_rw,
        strip_win_verbatim, user_home_dir,
    },
};
use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Output, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[inline]
fn outln(args: std::fmt::Arguments<'_>) {
    let _ = std::io::Write::write_fmt(&mut std::io::stdout().lock(), format_args!("{args}\n"));
}
#[inline]
fn errln(args: std::fmt::Arguments<'_>) {
    let _ = std::io::Write::write_fmt(&mut std::io::stderr().lock(), format_args!("{args}\n"));
}
macro_rules! println { ($($t:tt)*) => { outln(format_args!($($t)*)) }; }
macro_rules! eprintln { ($($t:tt)*) => { errln(format_args!($($t)*)) }; }

#[inline]
fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

#[inline]
fn resolve_target_repo(git_bin: &Path, t: &MetaTarget) -> Option<RepoContext> {
    let gd = t.git_dir_override.as_ref();
    RepoContext::resolve(git_bin, &t.global_args, &t.cwd_override, gd, &t.cli_cfg)
}

pub fn run_meta(cmd: MetaCmd, git_bin: &Path) -> i32 {
    match cmd {
        MetaCmd::Version => {
            let mut c = Command::new(git_bin);
            crate::guard::scrub_internal_zgit_env(&mut c);
            let out = c.arg("--version").output().ok();
            let s = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout));
            let gv = s.as_deref().map_or("git (unknown)", str::trim);
            println!("zgit {VERSION} (wrapping {gv} at {})", git_bin.display());
            0
        }
        MetaCmd::Help => {
            println!(
                "zgit {VERSION} — Drop-in `git` accelerator & hang guard\n\n\
                 USAGE:\n  \
                   zgit <any git arguments...>        Transparently accelerates `git log -S` / `git log -G`\n                                     \
                                                      with 100% byte-for-byte stock `git` output parity.\n  \
                   ln -s $(which zgit) ~/.local/bin/git   Zero-habit-change drop-in mode for shells & AI agents.\n\n\
                 ZGIT COMMANDS:\n  \
                   zgit --verify <git args...>        Prove byte-for-byte stdout, stderr, & status parity vs stock `git`\n  \
                   zgit --bench [--json] [--min-speedup <X>] [REPO_DIR]\n                                     \
                                                      Interleaved ABBA benchmark + RSS & parity gate vs stock `git`\n  \
                   zgit --doctor                      Inspect repo index, commit-graph Bloom status, & agent setup\n  \
                   zgit --rebuild-index               Force-rebuild the external `ZGITIDX1` cache for this repo\n  \
                   zgit --cache [--status|--gc|--warm [DIR]|--json]\n                                     \
                                                      Inspect, prune, or batch-warm `ZGITIDX1` repository indexes\n  \
                   zgit --audit-agents [--fix]        Check whether `~/.local/bin/git` routes agents through `zgit`\n  \
                   zgit --stats [--enable|--disable|--reset|--json]\n                                     \
                                                      Inspect or toggle local-only usage metrics (off by default)\n  \
                   zgit --update [--check] [--force]  Install the latest GitHub release (SHA-256 verified)\n  \
                   zgit --auto-update [on|off|status] Background update check every 24h (on by default)\n  \
                   zgit --zgit-version                Print `zgit` and wrapped stock `git` versions\n\n\
                 ENVIRONMENT:\n  \
                   ZGIT_BYPASS=1                      Bypass acceleration & supervision (`exec` stock `git` directly)\n  \
                   ZGIT_CACHE_MAX_MB=<MiB>            Cap per-user index cache budget (default: `512`)\n  \
                   ZGIT_NO_AUTO_UPDATE=1              Turn off background updates for this environment"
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
        MetaCmd::Update(a) => report_outcome(crate::self_update::run_update_cli(&a)),
        MetaCmd::AutoUpdate(a) => report_outcome(crate::self_update::run_autoupdate_cli(&a)),
        MetaCmd::Invalid(usage) => {
            eprintln!("zgit: invalid arguments\n{usage}");
            2
        }
    }
}

fn report_outcome(res: Result<String, (i32, String)>) -> i32 {
    match res {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{msg}");
            }
            0
        }
        Err((code, msg)) => {
            eprintln!("zgit: {msg}");
            code
        }
    }
}

static RECORDED_ROUTE_KIND: AtomicU16 = AtomicU16::new(0);

#[inline]
pub(crate) fn set_recorded_route_kind(kind: u16) {
    RECORDED_ROUTE_KIND.store(kind, Ordering::Relaxed);
}
#[inline]
pub(crate) fn get_recorded_route_kind() -> u16 {
    RECORDED_ROUTE_KIND.load(Ordering::Relaxed)
}

pub(crate) fn report_executed_route(label: &str) {
    let cur = get_recorded_route_kind();
    let kind = match label {
        l if l.starts_with("accelerated-log") && cur == crate::stats::ROUTE_ZERO_HIT_FAST => cur,
        l if l.starts_with("accelerated-log") => crate::stats::ROUTE_ACCEL_LOG,
        l if l.starts_with("singleflight") => crate::stats::ROUTE_SF_LEADER,
        l if l.starts_with("guarded-passthrough") => crate::stats::ROUTE_GUARDED_FALLBACK,
        _ => 0,
    };
    if kind != 0 {
        set_recorded_route_kind(kind);
    }
    if let Some(path) = env::var_os("ZGIT_REPORT_ROUTE_FILE") {
        let _ = atomic_write_private(Path::new(&path), "route", label.as_bytes(), false);
    }
}

fn run_doctor(git_bin: &Path, t: &MetaTarget) -> i32 {
    const REC: &str = "git commit-graph write --reachable --changed-paths";
    let print_comp = |wt: Option<&Path>, bare: bool| {
        for line in crate::companions::collect_doctor_companion_lines(wt, bare) {
            println!("{line}");
        }
    };
    println!("zgit {VERSION} doctor\n  stock git binary : {}", git_bin.display());
    if let Some(root) = cache_root_dir() {
        println!("  cache directory  : {} (external; never touches .git)", root.display());
    }
    let exe =
        env::current_exe().and_then(fs::canonicalize).map(strip_win_verbatim).unwrap_or_default();
    println!("  auto-update      : {}", crate::self_update::doctor_autoupdate_summary(&exe));
    let Some(repo) = resolve_target_repo(git_bin, t) else {
        let m = "not inside a Git repository (or custom GIT_COMMON_DIR/ceiling active)";
        println!("  repository       : {m}");
        print_comp(None, false);
        return 0;
    };
    let is_bare = repo.worktree_root.is_none();
    println!("  git common dir   : {}", repo.common_git_dir.display());
    if repo.cfg.passthrough_only {
        let m = "delegated to stock git (SHA-256, `log.follow`, or `diff.external` active)";
        println!("  HEAD commit      : {m}\n  mode             : passthrough-only");
        print_comp(repo.worktree_root.as_deref(), is_bare);
        return 0;
    }
    let hd = match repo.head_oid {
        Some(h) if h != ZERO_OID => hex_oid(&h).to_string(),
        _ => "unborn branch (no commits yet)".to_string(),
    };
    println!("  HEAD commit      : {hd}");

    if let Some(cp) = repo.cache_path() {
        heal_cache_permissions(&cp);
        if let Some(wp) = repo.worktree_walk_path() {
            heal_cache_permissions(&wp);
        }
        let cur_fps = compute_odb_and_shallow_fingerprints(&repo.common_git_dir);
        let idx_msg = match MappedIndex::open(&cp).filter(|m| m.verify_words()) {
            Some(idx) => {
                let (sat, mrg) = idx.saturated_and_merge_counts();
                let ok = cur_fps.is_some_and(|(fp, sh)| idx.cg_fp == fp && idx.shallow_fp == sh)
                    && repo.head_oid.is_some_and(|h| idx.has_current_walk(&repo, &h));
                let st = if ok {
                    "warm & current (full-body checksum verified)"
                } else {
                    "stale (rebuilds/syncs automatically on next query)"
                };
                let (nc, sz) = (idx.num_commits(), mib(idx.file_len() as u64));
                format!("{nc} commits ({sat} saturated, {mrg} merges), {sz:.2} MiB ({st})")
            }
            None => "not built or invalid (rebuilds automatically on next `log -S`/`-G`)".into(),
        };
        println!("  ZGITIDX1 index   : {idx_msg}");
    }

    let cg_s = repo.common_git_dir.join("objects/info/commit-graph");
    let cg_c = repo.common_git_dir.join("objects/info/commit-graphs/commit-graph-chain");
    let (bf_y, bf_n) = (" + changed-path Bloom filters", ", WITHOUT changed-path Bloom filters");
    let cg_msg = if cg_c.is_file() {
        match inspect_commit_graph_chain(&repo.common_git_dir) {
            Some((b, n)) => format!(
                "valid split chain ({n} layers, SHA-1 verified){}",
                if b { bf_y } else { bf_n }
            ),
            None => format!("CORRUPT split chain (`{REC}` recommended; zgit safely bypasses it)"),
        }
    } else if cg_s.is_file() {
        match inspect_commit_graph_file(&cg_s) {
            Some(true) => format!("valid SHA-1{bf_y} (optimal for `blame`)"),
            Some(false) => format!("valid SHA-1{bf_n} (`{REC}` recommended)"),
            None => {
                format!("CORRUPT or unsupported (`{REC}` recommended; zgit safely bypasses it)")
            }
        }
    } else {
        format!("missing (`{REC}` speeds up `git blame` up to 20x)")
    };
    println!("  commit-graph     : {cg_msg}");

    let (valid_packs, midx_status) = inspect_pack_store(&repo.common_git_dir);
    let midx_tail = match midx_status {
        Some((true, true)) => " + valid multi-pack-index (SHA-1 verified)",
        Some((true, false)) => {
            " + valid chained multi-pack-index (SHA-1 verified; per-pack indexes active)"
        }
        Some((false, _)) => ", CORRUPT multi-pack-index (`git multi-pack-index write` recommended)",
        None => "",
    };
    println!("  pack store       : {valid_packs} packfile(s){midx_tail}");

    let ast_f = crate::index::REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
    let ast_idx = repo.cfg.has_astextplain_textconv
        && repo.open_any_valid_index(git_bin).is_some_and(|m| (m.repo_flags & ast_f) != 0);
    let par_only = repo.cfg.index_off
        || repo.cfg.has_textconv_driver
        || repo.has_live_astextplain_attr()
        || ast_idx;
    let mode = if par_only {
        "parallel multi-core verify (`textconv`/grafts/replace active)"
    } else {
        "9-domain Bloom + DAG `ZGITIDX1` + stock `git` renderer active"
    };
    println!("  mode             : {mode}");
    print_comp(repo.worktree_root.as_deref(), is_bare);
    0
}

fn run_rebuild_index(git_bin: &Path, t: &MetaTarget) -> i32 {
    let Some(repo) = resolve_target_repo(git_bin, t) else {
        eprintln!("zgit: not inside a standard Git repository");
        return 1;
    };
    if repo.cfg.passthrough_only || repo.cfg.index_off {
        let why = if repo.cfg.passthrough_only {
            "uses SHA-256, partial clone, or custom diff drivers"
        } else {
            "has grafts, replace refs, or custom object directories"
        };
        println!("Repository {why}; ZGITIDX1 index is not used.");
        return 0;
    }
    if repo.head_oid.is_none_or(|h| h == ZERO_OID) {
        println!("HEAD has no commits yet; skipping index build.");
        return 0;
    }
    let (t0, force) = (Instant::now(), env::var_os("ZGIT_AUTOWARM_CHILD").is_none());
    let Some(idx) = load_or_update_index(git_bin, &repo, &t.global_args, force) else {
        eprintln!("zgit: failed to build ZGITIDX1 index");
        return 1;
    };
    let (ms, nc, sz) =
        (t0.elapsed().as_secs_f64() * 1000.0, idx.num_commits(), mib(idx.file_len() as u64));
    let zrg_ok = force
        && repo.worktree_root.as_ref().is_some_and(|wt| {
            crate::companions::cowarm_zengrep_repos(std::slice::from_ref(wt)).is_some_and(|n| n > 0)
        });
    let zrg = if zrg_ok { " (+ ZenGrep .zidx warmed)" } else { "" };
    println!("Rebuilt ZGITIDX1: {nc} commits indexed in {ms:.1} ms ({sz:.2} MiB){zrg}");
    0
}

fn status_tuple(s: ExitStatus) -> (Option<i32>, Option<i32>) {
    #[cfg(unix)]
    return (s.code(), std::os::unix::process::ExitStatusExt::signal(&s));
    #[cfg(not(unix))]
    (s.code(), None)
}

struct SubprocRun {
    output: Output,
    elapsed_ms: f64,
    peak_rss_kib: Option<u64>,
}

type SubRes = Option<SubprocRun>;

fn run_subproc(bin: &Path, args: &[OsString], gb: Option<&Path>, rf: Option<&Path>) -> SubRes {
    let mut cmd = Command::new(bin);
    crate::guard::scrub_internal_zgit_env(&mut cmd);
    cmd.env("GIT_PAGER", "cat").env("ZGIT_NO_STATS", "1").args(args);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(g) = gb {
        cmd.env_remove("ZGIT_SEEN_BINS").env("ZGIT_GIT_BIN", g);
    }
    if let Some(r) = rf {
        cmd.env("ZGIT_REPORT_ROUTE_FILE", r);
    }
    let t0 = Instant::now();
    #[cfg(all(unix, not(target_os = "solaris")))]
    {
        use std::{io::Read as _, os::unix::process::ExitStatusExt as _};
        let mut child = cmd.spawn().ok()?;
        let pid = child.id() as libc::pid_t;
        let (mut out_pipe, mut err_pipe) = (child.stdout.take()?, child.stderr.take()?);
        drop(child.stdin.take());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let spawn_ok = std::thread::scope(|s| {
            let Ok(eh) = std::thread::Builder::new()
                .spawn_scoped(s, || drop(err_pipe.read_to_end(&mut stderr)))
            else {
                return false;
            };
            let _ = out_pipe.read_to_end(&mut stdout);
            let _ = eh.join();
            true
        });
        if !spawn_ok {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let (mut raw_st, mut ru): (libc::c_int, libc::rusage) = unsafe { (0, std::mem::zeroed()) };
        let rc = loop {
            let r = unsafe { libc::wait4(pid, &mut raw_st, 0, &mut ru) };
            if r >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break r;
            }
        };
        drop(child);
        if rc < 0 {
            return None;
        }
        let rss_raw = ru.ru_maxrss.max(0) as u64;
        let rss_kib = if cfg!(target_os = "macos") { rss_raw / 1024 } else { rss_raw };
        Some(SubprocRun {
            output: Output { status: ExitStatus::from_raw(raw_st), stdout, stderr },
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            peak_rss_kib: Some(rss_kib),
        })
    }
    #[cfg(any(not(unix), target_os = "solaris"))]
    {
        let (output, elapsed_ms) = (cmd.output().ok()?, t0.elapsed().as_secs_f64() * 1000.0);
        Some(SubprocRun { output, elapsed_ms, peak_rss_kib: None })
    }
}

fn run_verify(git_bin: &Path, git_args: &[OsString]) -> i32 {
    if git_args.is_empty() {
        eprintln!("usage: zgit --verify <git arguments...>");
        return 2;
    }
    match classify_invocation(git_args, false) {
        CommandRoute::ZgitMeta(_) => {
            eprintln!("zgit: --verify expects standard git arguments, not zgit meta-flags");
            return 2;
        }
        CommandRoute::DirectExec => {
            let m = "--verify runs the command twice, so it only accepts read-only commands (log, diff, show, status, blame, ...)";
            eprintln!("zgit: {m}");
            return 2;
        }
        _ => {}
    }
    let Ok(self_exe) = env::current_exe() else { return 1 };
    let route_file = cache_root_dir().and_then(|d| {
        create_private_dir_all(&d).ok()?;
        let p = d.join(format!("verify.route.tmp.{}", std::process::id()));
        open_private_rw(&p, true).ok().map(|_| p)
    });
    let rf_ref = route_file.as_deref();
    let pair = run_subproc(git_bin, git_args, None, None)
        .and_then(|g| Some((g, run_subproc(&self_exe, git_args, Some(git_bin), rf_ref)?)));
    let route = route_file
        .and_then(|rf| {
            let s = fs::read_to_string(&rf).ok();
            let _ = fs::remove_file(&rf);
            s
        })
        .filter(|x| !x.trim().is_empty())
        .unwrap_or_else(|| "unreported (early-exit)".to_string());
    let Some((s_run, z_run)) = pair else { return 1 };
    let (s_out, gm, z_out, zm) = (s_run.output, s_run.elapsed_ms, z_run.output, z_run.elapsed_ms);
    let (s_st, z_st) = (status_tuple(s_out.status), status_tuple(z_out.status));
    let (sh, zh) = (crate::auth::fnv1a_128(&s_out.stdout), crate::auth::fnv1a_128(&z_out.stdout));
    let (so, se, zo, ze) =
        (s_out.stdout.len(), s_out.stderr.len(), z_out.stdout.len(), z_out.stderr.len());
    if s_st == z_st && s_out.stdout == z_out.stdout && s_out.stderr == z_out.stderr {
        let sp = gm / zm.max(0.001);
        let p1 = format!(
            "PASS [{route}] byte-identical ({so} B stdout, {se} B stderr, hash {sh:032x}, status {s_st:?})"
        );
        println!("{p1} | git: {gm:.2} ms vs zgit: {zm:.2} ms ({sp:.1}x)");
        0
    } else {
        let gl =
            format!("  stock git: status={s_st:?}, stdout={so} B, stderr={se} B, hash={sh:032x}");
        let zl =
            format!("  zgit     : status={z_st:?}, stdout={zo} B, stderr={ze} B, hash={zh:032x}");
        eprintln!("FAIL [{route}] parity mismatch!\n{gl}\n{zl}");
        1
    }
}

fn sample_benchmark_token(git_bin: &Path, global_prefix: &[OsString]) -> String {
    const SKIP: &str = "return import public static struct string String";
    let mut probe = global_prefix.to_vec();
    probe.extend(["log", "-n", "15", "-p", "--format="].into_iter().map(OsString::from));
    if let Some(run) = run_subproc(git_bin, &probe, None, None) {
        for line in run
            .output
            .stdout
            .split(|&b| b == b'\n')
            .filter(|l| l.starts_with(b"+") && !l.starts_with(b"+++"))
        {
            let mut s = &line[1..];
            while let Some(pos) = s.iter().position(|b| b.is_ascii_alphabetic() || *b == b'_') {
                s = &s[pos..];
                let len = s.iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
                if (6..=24).contains(&len)
                    && let Ok(ts) = std::str::from_utf8(&s[..len])
                    && !SKIP.split_whitespace().any(|w| w == ts)
                {
                    return ts.to_string();
                }
                s = &s[len..];
            }
        }
    }
    "Command::new".to_string()
}

fn run_bench(git_bin: &Path, t: &MetaTarget) -> i32 {
    let global_prefix = &t.global_args;
    let Some(repo) = resolve_target_repo(git_bin, t) else {
        eprintln!("zgit: target is not a Git repository");
        return 1;
    };
    let Ok(self_exe) = env::current_exe() else { return 1 };
    let rp = json_escape_str(&repo.common_git_dir.display().to_string());

    if repo.cfg.passthrough_only || repo.cfg.index_off {
        if t.bench_json {
            println!(
                "{{\"skipped\":true,\"reason\":\"passthrough_only_or_index_off\",\"repo\":\"{rp}\"}}"
            );
        } else {
            let m = "ZGITIDX1 index is not used in this repository (partial clone, grafted, replaced, custom ODB, or SHA-256); nothing to benchmark.";
            println!("{m}");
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
    let (cold_ms, nc, idx_bytes) =
        (t_build.elapsed().as_secs_f64() * 1000.0, idx.num_commits(), idx.file_len());
    if !t.bench_json {
        let sz = mib(idx_bytes as u64);
        println!("Cold ZGITIDX1 build: {nc} commits in {cold_ms:.1} ms ({sz:.2} MiB)\n");
    }

    let sample_tok = sample_benchmark_token(git_bin, global_prefix);
    let rx_tok = format!("{sample_tok}[A-Za-z0-9_]*");
    let (st, z99) = (sample_tok.as_str(), "__zgit_never_exists_sentinel_99__");
    let q0 = ["log", "--oneline", "-S", z99];
    let q1 = ["log", "--oneline", "-S", st];
    let q2 = ["log", "-n", "1", "--oneline", "-S", st];
    let q3 = ["log", "-p", "-S", st];
    let q4 = ["log", "--oneline", "-G", rx_tok.as_str()];
    let mut cases: Vec<(&str, &[&str])> = vec![
        ("0-hit missing symbol (-S)", &q0),
        ("Exact symbol (-S --oneline)", &q1),
        ("First match (-n 1 -S)", &q2),
        ("Patch history (-S -p)", &q3),
        ("Regex hunk search (-G)", &q4),
        ("Commit count (rev-list)", &["rev-list", "--count", "HEAD"]),
    ];
    if nc >= 2 {
        const DIFF_Q: &[&str] = &["diff", "--no-renames", "--name-only", "HEAD~1", "HEAD"];
        cases.push(("Changed files (--name-only)", DIFF_Q));
    }

    let sep = "-".repeat(90);
    if !t.bench_json {
        let (q, g, z, s, r) = ("Query", "git (ms)", "zgit (ms)", "Speedup", "RSS (MiB)");
        println!("{q:<30} {g:>10} {z:>10} {s:>8} {r:>10}   Parity (ABBAx3)\n{sep}");
    }
    let (mut speedups, mut json_cases) =
        (Vec::with_capacity(cases.len()), Vec::with_capacity(cases.len()));

    for (label, q_args) in cases {
        let mut full_args = global_prefix.clone();
        full_args.extend(q_args.iter().map(OsString::from));
        let run_g = || run_subproc(git_bin, &full_args, None, None);
        let run_z = || run_subproc(&self_exe, &full_args, Some(git_bin), None);

        // 1 untimed warmup pair verified byte-for-byte before interleaved ABBA rounds.
        let (Some(w_git), Some(w_zgit)) = (run_g(), run_z()) else { return 1 };
        let (ref_st, ref_out) = (status_tuple(w_git.output.status), &w_git.output);
        let matches_ref = |o: &Output| {
            status_tuple(o.status) == ref_st
                && o.stdout == ref_out.stdout
                && o.stderr == ref_out.stderr
        };
        if !matches_ref(&w_zgit.output) {
            eprintln!("PARITY FAILURE on warmup benchmark query `{label}`!");
            return 1;
        }

        const ROUNDS: usize = 3;
        let (mut g_times, mut z_times) = ([0.0f64; ROUNDS * 2], [0.0f64; ROUNDS * 2]);
        let (mut g_rss_max, mut z_rss_max) = (w_git.peak_rss_kib, w_zgit.peak_rss_kib);

        for r in 0..ROUNDS {
            let (Some(a1), Some(b1)) = (run_g(), run_z()) else { return 1 };
            let (Some(b2), Some(a2)) = (run_z(), run_g()) else { return 1 };
            if [&a1, &b1, &b2, &a2].iter().any(|s| !matches_ref(&s.output)) {
                eprintln!("PARITY FAILURE on ABBA benchmark query `{label}` (round {r})!");
                return 1;
            }
            (g_times[r * 2], g_times[r * 2 + 1]) = (a1.elapsed_ms, a2.elapsed_ms);
            (z_times[r * 2], z_times[r * 2 + 1]) = (b1.elapsed_ms, b2.elapsed_ms);
            g_rss_max = g_rss_max.into_iter().chain(a1.peak_rss_kib).chain(a2.peak_rss_kib).max();
            z_rss_max = z_rss_max.into_iter().chain(b1.peak_rss_kib).chain(b2.peak_rss_kib).max();
        }
        g_times.sort_by(f64::total_cmp);
        z_times.sort_by(f64::total_cmp);
        let (gm, zm) = (0.5 * (g_times[2] + g_times[3]), 0.5 * (z_times[2] + z_times[3]));
        let (gi, zi, sp) = (g_times[4] - g_times[1], z_times[4] - z_times[1], gm / zm.max(0.01));
        speedups.push(sp);

        let nb = ref_out.stdout.len();
        if t.bench_json {
            let opt_j = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |x| x.to_string());
            let (ql, gr, zr) = (json_escape_str(label), opt_j(g_rss_max), opt_j(z_rss_max));
            json_cases.push(format!("{{\"query\":\"{ql}\",\"git_median_ms\":{gm:.3},\"git_iqr_ms\":{gi:.3},\"zgit_median_ms\":{zm:.3},\"zgit_iqr_ms\":{zi:.3},\"speedup\":{sp:.3},\"git_peak_rss_kib\":{gr},\"zgit_peak_rss_kib\":{zr},\"stdout_bytes\":{nb},\"abba_samples\":6,\"parity_exact\":true}}"));
        } else {
            let rss = z_rss_max
                .map_or_else(|| "      n/a".into(), |k| format!("{:>9.1}", k as f64 / 1024.0));
            println!("{label:<30} {gm:>10.2} {zm:>10.2} {sp:>7.1}x {rss}   EXACT ({nb} B)");
        }
    }

    let ln_sum: f64 = speedups.iter().map(|s| s.max(1e-6).ln()).sum();
    let geomean = (ln_sum / (speedups.len().max(1) as f64)).exp();
    let (gate_ok, runs) = (t.bench_min_speedup.is_none_or(|m| geomean >= m), speedups.len() * 7);
    if t.bench_json {
        let (min_j, cs) = (
            t.bench_min_speedup.map_or_else(|| "null".into(), |m| format!("{m:.3}")),
            json_cases.join(","),
        );
        println!(
            "{{\"repo\":\"{rp}\",\"commits\":{nc},\"index_bytes\":{idx_bytes},\"cold_build_ms\":{cold_ms:.3},\"protocol\":\"ABBAx3\",\"geomean_speedup\":{geomean:.3},\"min_speedup_gate\":{min_j},\"gate_passed\":{gate_ok},\"parity_exact\":true,\"cases\":[{cs}]}}"
        );
    } else {
        println!(
            "{sep}\nGeometric-mean ABBA speedup: {geomean:.2}x ({runs}/{runs} runs byte-identical)"
        );
    }
    if let Some(min_s) = t.bench_min_speedup.filter(|_| !gate_ok) {
        let m = format!(
            "ABBA benchmark gate FAILED: geomean speedup {geomean:.2}x < required {min_s:.2}x"
        );
        eprintln!("zgit: {m}");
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
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "symlinks unsupported"))
    }
}

fn link_or_copy_shim(src: &Path, dst: &Path) -> std::io::Result<&'static str> {
    match create_file_symlink(src, dst) {
        Ok(()) => Ok("symlink"),
        #[cfg(not(windows))]
        Err(e) => Err(e),
        #[cfg(windows)]
        Err(_) if fs::hard_link(src, dst).is_ok() => Ok("hardlink"),
        #[cfg(windows)]
        Err(_) => fs::copy(src, dst).map(|_| "copy"),
    }
}

fn is_any_zgit_shim(p: &Path) -> bool {
    let link_zgit = fs::read_link(p).ok().and_then(|t| {
        t.file_name().map(|n| n.eq_ignore_ascii_case("zgit") || n.eq_ignore_ascii_case("zgit.exe"))
    });
    link_zgit == Some(true) || crate::wrapper::is_zgit_shim_binary(p)
}

fn is_active_zgit_shim(shim: &Path, self_exe: &Path) -> bool {
    let same_canon = fs::canonicalize(shim).map(strip_win_verbatim).is_ok_and(|t| t == self_exe);
    #[cfg(not(windows))]
    return same_canon;
    #[cfg(windows)]
    {
        same_canon
            || (matches!((fs::metadata(shim), fs::metadata(self_exe)), (Ok(m1), Ok(m2)) if m1.len() == m2.len())
                && is_any_zgit_shim(shim))
    }
}

fn install_agent_shim(bin: &Path, exe: &Path, git_nm: &str, zgit_nm: &str) -> Result<(), String> {
    let (bin_label, git_shim, zgit_link) = (bin.display(), bin.join(git_nm), bin.join(zgit_nm));
    fs::create_dir_all(bin).map_err(|_| String::new())?;
    let bin_meta = fs::symlink_metadata(bin).map_err(|_| String::new())?;
    if bin_meta.file_type().is_symlink() {
        return Err(format!("zgit: refusing to write shim into symlinked directory {bin_label}"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::uid(&bin_meta) != crate::sys::euid() {
        let m = "refusing to write shim into directory owned by another user";
        return Err(format!("zgit: {m}: {bin_label}"));
    }
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    let staged = bin.join(format!(".git.zgit-stage.{pid}.{nonce:x}"));
    let _ = fs::remove_file(&staged);
    let shim_kind = link_or_copy_shim(exe, &staged)
        .map_err(|e| format!("zgit: failed to stage shim {}: {e}", git_shim.display()))?;
    if let Ok(meta) = git_shim.symlink_metadata()
        && !is_any_zgit_shim(&git_shim)
    {
        let backup = bin.join(format!("{git_nm}.bak-pre-zgit"));
        if backup.symlink_metadata().is_ok() {
            let _ = fs::rename(&backup, bin.join(format!("{git_nm}.bak-pre-zgit.{pid}.{nonce:x}")));
        }
        let backed = if meta.file_type().is_symlink() {
            fs::read_link(&git_shim).and_then(|tgt| create_file_symlink(&tgt, &backup))
        } else {
            fs::copy(&git_shim, &backup).map(|_| ())
        };
        if let Err(e) = backed {
            let _ = fs::remove_file(&staged);
            return Err(format!("zgit: failed to back up {}: {e}", git_shim.display()));
        }
        println!("  backed up existing {bin_label}/{git_nm} -> {}", backup.display());
    }
    if !zgit_link.exists() {
        let _ = fs::remove_file(&zgit_link);
        let _ = link_or_copy_shim(exe, &zgit_link);
    }
    if let Err(e) = atomic_replace_file(&staged, &git_shim) {
        let _ = fs::remove_file(&staged);
        return Err(format!("zgit: failed to activate shim {}: {e}", git_shim.display()));
    }
    println!("  installed {shim_kind:<10} : {} -> {}", git_shim.display(), exe.display());
    Ok(())
}

fn preferred_shim_target(self_exe: &Path, canon_local: &Path, zgit_name: &str) -> PathBuf {
    let resolves_to_self = |cand: &Path| {
        cand.is_absolute()
            && cand != self_exe
            && cand.components().all(|c| {
                !matches!(c, std::path::Component::CurDir | std::path::Component::ParentDir)
            })
            && fs::canonicalize(cand).map(strip_win_verbatim).ok().as_deref() == Some(self_exe)
    };
    for anc in self_exe.ancestors() {
        if anc.file_name().is_some_and(|n| n == "Cellar")
            && let Some(prefix) = anc.parent()
        {
            for rel in ["opt/zengit/bin", "bin"] {
                let cand = prefix.join(rel).join(zgit_name);
                if resolves_to_self(&cand) {
                    return cand;
                }
            }
        }
    }
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os).filter(|d| d.is_absolute()) {
            let cd = strip_win_verbatim(fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone()));
            if cd != canon_local {
                let cand = dir.join(zgit_name);
                if resolves_to_self(&cand) {
                    return cand;
                }
            }
        }
    }
    self_exe.to_path_buf()
}

fn run_audit_agents(git_bin: &Path, fix: bool) -> i32 {
    let Ok(self_exe) = env::current_exe().and_then(fs::canonicalize).map(strip_win_verbatim) else {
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
    let (git_name, zgit_name) =
        if cfg!(windows) { ("git.exe", "zgit.exe") } else { ("git", "zgit") };
    let canon_or_self =
        |p: &Path| strip_win_verbatim(fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    let (canon_local, canon_stock) =
        (canon_or_self(&local_bin), git_bin.parent().map(canon_or_self));
    let local_bin_ahead = env::var_os("PATH").is_some_and(|p| {
        env::split_paths(&p).find_map(|d| {
            let cd = canon_or_self(&d);
            if d == local_bin || cd == canon_local {
                return Some(true);
            }
            (canon_stock.as_deref() == Some(cd.as_path()) || d.join(git_name).is_file())
                .then_some(false)
        }) == Some(true)
    });
    let shim_active = is_active_zgit_shim(&local_bin.join(git_name), &self_exe);
    let shim_st = if shim_active { "ACTIVE -> routes to zgit" } else { "not linked to zgit" };
    let path_st = if local_bin_ahead {
        "ACTIVE -> precedes stock git in PATH (Claude Code, Codex, Cursor, Grok CLI, OpenCode, & shells inherit zgit)"
    } else {
        "not ahead of stock git in PATH (prepend bin dir to PATH for zero-config agent acceleration)"
    };
    let bin_disp = local_bin.display();
    println!("zgit agent & PATH audit:\n  zgit binary          : {}", self_exe.display());
    println!("  {bin_disp}/{git_name:<7} : {shim_st}\n  bin dir in PATH      : {path_st}");

    if fix && !shim_active {
        let shim_exe = preferred_shim_target(&self_exe, &canon_local, zgit_name);
        if let Err(msg) = install_agent_shim(&local_bin, &shim_exe, git_name, zgit_name) {
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
            return 1;
        }
    } else if !shim_active {
        println!("  to activate          : run `zgit --audit-agents --fix`");
    }
    for line in crate::companions::collect_agent_audit_companion_lines(fix) {
        println!("{line}");
    }
    0
}

fn repo_display_name(common_git_dir: Option<&Path>, fallback_stem: &str) -> String {
    if let Some(g) = common_git_dir {
        let n = if g.file_name().is_some_and(|x| x == ".git") {
            g.parent().and_then(|p| p.file_name()).or_else(|| g.file_name())
        } else {
            g.file_name()
        };
        if let Some(s) = n {
            return s.to_string_lossy().into_owned();
        }
    }
    fallback_stem.chars().take(12).collect()
}

fn is_umbrella_system_dir(canon: &Path) -> bool {
    const UMBRELLA: &str = "/tmp /var/tmp /run/media /proc /sys /dev /etc /usr /var";
    let (comps, s): (Vec<_>, _) = (canon.components().collect(), canon.to_string_lossy());
    comps.len() <= 2
        || UMBRELLA.split_whitespace().any(|u| u == s)
        || (comps.len() <= 4 && comps[1].as_os_str() == "run" && comps[2].as_os_str() == "media")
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
    let is_skip = crate::companions::is_skipped_discovery_dir_name;
    let mut subdirs: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| {
            !is_skip(e.file_name().as_encoded_bytes())
                && e.file_type().is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
        })
        .map(|e| e.path())
        .collect();
    subdirs.sort();
    for d in subdirs {
        discover_git_repos_bounded(&d, depth + 1, max_depth, out);
    }
}

fn regular_files(dir: &Path) -> Vec<(PathBuf, fs::Metadata)> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    rd.flatten()
        .filter_map(|e| e.metadata().ok().filter(|m| m.is_file()).map(|m| (e.path(), m)))
        .collect()
}

fn cache_status(root: &Path, json: bool) -> i32 {
    let mut indexes = Vec::new();
    let (mut walk_count, mut sf_count, mut total_bytes) = (0usize, 0usize, 0u64);
    for (p, meta) in regular_files(root) {
        total_bytes = total_bytes.saturating_add(meta.len());
        match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
            "zgidx" => {
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
                let info = inspect_zgidx_entry(&p);
                let ok_repo = info.common_git_dir.as_ref().is_none_or(|g| g.exists());
                let disp = repo_display_name(info.common_git_dir.as_deref(), &stem);
                indexes.push((disp, stem, info, ok_repo));
            }
            "zgwalk" => walk_count += 1,
            _ => {}
        }
    }
    for (sp, meta) in regular_files(&root.join("singleflight")) {
        total_bytes = total_bytes.saturating_add(meta.len());
        sf_count += usize::from(sp.extension().and_then(|e| e.to_str()) == Some("flight"));
    }
    indexes.sort_by(|a, b| b.2.file_bytes.cmp(&a.2.file_bytes).then_with(|| a.0.cmp(&b.0)));

    if json {
        let mut arr = String::from("[");
        for (i, (label, stem, info, repo_exists)) in indexes.iter().enumerate() {
            if i > 0 {
                arr.push(',');
            }
            let ver = info.version.map_or_else(|| "null".into(), |v| v.to_string());
            let (lb, id, vc) = (json_escape_str(label), json_escape_str(stem), info.valid_current);
            let (nc, mg, sat, fb) =
                (info.num_commits, info.merges, info.saturated, info.file_bytes);
            let _ = write!(
                arr,
                "{{\"repo\":\"{lb}\",\"id\":\"{id}\",\"valid\":{vc},\"repo_exists\":{repo_exists},\"version\":{ver},\"commits\":{nc},\"merges\":{mg},\"saturated\":{sat},\"bytes\":{fb}}}"
            );
        }
        arr.push(']');
        let (cd, ic) = (json_escape_str(&root.to_string_lossy()), indexes.len());
        println!(
            "{{\"cache_dir\":\"{cd}\",\"format_version\":{FORMAT_VERSION},\"index_count\":{ic},\"worktree_sidecars\":{walk_count},\"singleflight_slots\":{sf_count},\"total_bytes\":{total_bytes},\"indexes\":{arr}}}"
        );
        return 0;
    }

    let (tot_mb, ic) = (mib(total_bytes), indexes.len());
    println!("zgit cache status (format v{FORMAT_VERSION}, dir: {})", root.display());
    println!(
        "  total footprint : {tot_mb:.2} MiB ({ic} repo index(es), {walk_count} worktree sidecar(s), {sf_count} singleflight slot(s))"
    );
    for (label, _, info, repo_exists) in &indexes {
        let state = if !info.valid_current {
            info.version.map_or_else(|| "invalid".into(), |v| format!("stale-format-v{v}"))
        } else if !repo_exists {
            "orphaned-repo".into()
        } else {
            format!("v{FORMAT_VERSION} ok")
        };
        let (nc, mg, sz) = (info.num_commits, info.merges, mib(info.file_bytes));
        println!("    {label:<22} {nc:>7} commits ({mg:>4} merges)  {sz:>6.2} MiB  [{state}]");
    }
    0
}

/// Removes staging folders a killed self-update left behind, returning `(folders, bytes)`.
pub(crate) fn sweep_stale_update_dirs(root: &Path) -> (usize, u64) {
    use crate::{self_update::STALE_AFTER, sys::modified_within};
    fn tree_bytes(dir: &Path) -> u64 {
        let size = |e: fs::DirEntry| match e.metadata() {
            Ok(m) if m.is_dir() => tree_bytes(&e.path()),
            m => m.map_or(0, |m| m.len()),
        };
        fs::read_dir(dir).into_iter().flatten().flatten().map(size).sum()
    }
    let (mut dirs, mut bytes) = (0usize, 0u64);
    for e in fs::read_dir(root).into_iter().flatten().flatten() {
        if e.file_name().as_encoded_bytes().starts_with(b"update-tmp.")
            && e.file_type().is_ok_and(|t| t.is_dir())
            && modified_within(&e.path(), STALE_AFTER) == Some(false)
        {
            let len = tree_bytes(&e.path());
            if fs::remove_dir_all(e.path()).is_ok() {
                (dirs, bytes) = (dirs + 1, bytes.saturating_add(len));
            }
        }
    }
    (dirs, bytes)
}

fn cache_gc(root: &Path) -> i32 {
    let (mut removed_files, mut reclaimed_bytes, now) = (0usize, 0u64, SystemTime::now());
    let mut reclaim = |p: &Path, len: u64| {
        if fs::remove_file(p).is_ok() {
            reclaimed_bytes = reclaimed_bytes.saturating_add(len);
            removed_files += 1;
        }
    };
    let age_secs = |m: &fs::Metadata| {
        m.modified().ok().and_then(|t| now.duration_since(t).ok()).map_or(0, |d| d.as_secs())
    };

    for (p, meta) in regular_files(root) {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if ext == "zgidx" {
            let info = inspect_zgidx_entry(&p);
            let dead = info
                .common_git_dir
                .as_ref()
                .is_some_and(|g| !is_removable_mount_path(g) && !g.exists());
            let keep_valid = info.valid_current || crate::index::is_newer_authentic_zgidx(&p);
            if (!keep_valid || dead)
                && let Ok(lf) = open_private_rw(&p.with_extension("zgidx.lock"), false)
                && lf.try_lock().is_ok()
            {
                reclaim(&p, meta.len());
                for sub_ext in ["zgmeta", "zgfp", "zgidx.autowarm"] {
                    let sp = p.with_extension(sub_ext);
                    if let Ok(sm) = fs::metadata(&sp) {
                        reclaim(&sp, sm.len());
                    }
                }
                // Never unlink a held flock file; releasing `lf` keeps inode identity intact.
                drop(lf);
            }
        } else {
            let age = age_secs(&meta);
            let is_tmp = fname.contains(".tmp.") || fname.contains(".retire.") || ext == "autowarm";
            let bad_walk = ext == "zgwalk"
                && (age >= 14 * 86_400
                    || open_private_ro(&p).is_some_and(|mut wf| {
                        let mut m8 = [0u8; 8];
                        std::io::Read::read_exact(&mut wf, &mut m8).is_err() || &m8 != WALK_MAGIC
                    }));
            let orphan_meta = age >= 300
                && matches!(ext, "zgmeta" | "zgfp")
                && !p.with_extension("zgidx").exists();
            if (age >= 300 && is_tmp) || bad_walk || orphan_meta {
                reclaim(&p, meta.len());
            }
        }
    }
    for (sp, meta) in regular_files(&root.join("singleflight")) {
        let sf_ext = sp.extension().and_then(|e| e.to_str()).unwrap_or("");
        let sf_name = sp.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let age = age_secs(&meta);
        let stale_flight = age >= 60 && (sf_ext == "flight" || sf_name.contains(".tmp."));
        let lock_guard = (sf_ext == "lock"
            && age >= 3600
            && !["slot_", "batch_", "wtoken_", "rnw_"].iter().any(|p| sf_name.starts_with(p))
            && sf_name != ".prune.lock"
            && !sp.with_extension("flight").exists())
        .then(|| open_private_rw(&sp, false).ok())
        .flatten()
        .filter(|lf| lf.try_lock().is_ok());
        if stale_flight || lock_guard.is_some() {
            reclaim(&sp, meta.len());
        }
        drop(lock_guard);
    }
    let (stage_dirs, stage_bytes) = sweep_stale_update_dirs(root);
    let (lru_files, lru_bytes) = enforce_cache_budget(root);
    let (rf, mb) = (
        removed_files + stage_dirs + lru_files,
        mib(reclaimed_bytes.saturating_add(stage_bytes).saturating_add(lru_bytes)),
    );
    println!("zgit cache gc: removed {rf} stale/orphaned file(s), reclaimed {mb:.2} MiB");
    0
}

fn cache_warm(git_bin: &Path, dirs: Vec<OsString>) -> i32 {
    let targets: Vec<PathBuf> = if dirs.is_empty() {
        let Ok(c) = env::current_dir()
            .inspect_err(|e| eprintln!("zgit: cannot resolve current directory: {e}"))
        else {
            return 1;
        };
        vec![c]
    } else {
        dirs.into_iter().map(PathBuf::from).collect()
    };
    let (mut repos, mut deep_repos, mut used_zenfind) = (Vec::new(), Vec::new(), false);
    for t in targets {
        let Ok(canon) = fs::canonicalize(&t).map(strip_win_verbatim) else {
            eprintln!("zgit: skipping missing path {}", t.display());
            continue;
        };
        if canon.join(".git").exists() {
            repos.push(canon);
            continue;
        }
        if is_umbrella_system_dir(&canon) {
            let cd = canon.display();
            eprintln!(
                "zgit: refusing broad system directory {cd} (pass a specific workspace folder)"
            );
            return 2;
        }
        discover_git_repos_bounded(&canon, 0, 2, &mut repos);
        used_zenfind |= crate::companions::discover_git_repos_via_zenfind(&canon, &mut deep_repos);
    }
    repos.sort();
    repos.dedup();
    repos.truncate(256);
    deep_repos.sort();
    deep_repos.dedup();
    for r in deep_repos {
        if repos.len() < 256 && !repos.contains(&r) {
            repos.push(r);
        }
    }
    repos.sort();
    if repos.is_empty() {
        let how =
            if used_zenfind { "searched via ZenFind + depth <= 2" } else { "searched depth <= 2" };
        println!("zgit cache warm: no Git repositories found ({how})");
        return 0;
    }

    let (t0, workers) = (Instant::now(), repos.len().clamp(1, 4));
    let mut slots: Vec<Option<WarmOutcome>> = (0..repos.len()).map(|_| None).collect();
    let mut ran_parallel = false;
    if workers > 1 {
        set_active_warm_repos(workers);
        let (cursor, out_mtx) = (AtomicUsize::new(0), Mutex::new(&mut slots[..]));
        std::thread::scope(|s| {
            for _ in 0..workers {
                let (cur_ref, out_ref, repos_ref) = (&cursor, &out_mtx, &repos);
                ran_parallel |= std::thread::Builder::new()
                    .spawn_scoped(s, move || {
                        loop {
                            let idx = cur_ref.fetch_add(1, Ordering::Relaxed);
                            let Some(rdir) = repos_ref.get(idx) else { break };
                            let res = warm_single_repo(git_bin, rdir);
                            if let Ok(mut g) = out_ref.lock() {
                                g[idx] = Some(res);
                            }
                        }
                    })
                    .is_ok();
            }
        });
        set_active_warm_repos(1);
    }
    if !ran_parallel {
        for (i, rdir) in repos.iter().enumerate() {
            slots[i] = Some(warm_single_repo(git_bin, rdir));
        }
    }

    let results: Vec<WarmOutcome> = slots.into_iter().flatten().collect();
    let (mut ok_count, mut worktree_roots) = (0usize, Vec::with_capacity(results.len()));
    for (name, wt_opt, indexed, ms) in &results {
        if let Some(wt) = wt_opt {
            worktree_roots.push(wt.clone());
        }
        if let Some((commits, bytes)) = *indexed {
            ok_count += 1;
            let sz = mib(bytes);
            println!("  warmed {name:<24} {commits:>7} commits  {sz:>6.2} MiB  ({ms:>6.1} ms)");
        }
    }
    worktree_roots.sort();
    worktree_roots.dedup();
    let mut extras = Vec::new();
    if used_zenfind {
        extras.push("ZenFind deep discovery".to_string());
    }
    if let Some(zn) = crate::companions::cowarm_zengrep_repos(&worktree_roots).filter(|&n| n > 0) {
        extras.push(format!("{zn} ZenGrep .zidx warmed"));
    }
    let suffix =
        if extras.is_empty() { String::new() } else { format!(" [{}]", extras.join(" + ")) };
    let (tot, ms) = (results.len(), t0.elapsed().as_secs_f64() * 1000.0);
    println!("zgit cache warm: {ok_count}/{tot} repo(s) ready in {ms:.1} ms{suffix}");
    0
}

fn run_cache_cmd(git_bin: &Path, action: CacheAction) -> i32 {
    let Some(root) = cache_root_dir() else {
        eprintln!("zgit: cannot resolve cache directory");
        return 1;
    };
    match action {
        CacheAction::Status { json } => cache_status(&root, json),
        CacheAction::Gc => cache_gc(&root),
        CacheAction::Warm { dirs } => cache_warm(git_bin, dirs),
    }
}

type WarmOutcome = (String, Option<PathBuf>, Option<(usize, u64)>, f64);

fn warm_single_repo(git_bin: &Path, rdir: &Path) -> WarmOutcome {
    let t0 = Instant::now();
    let name = rdir
        .file_name()
        .map_or_else(|| rdir.display().to_string(), |n| n.to_string_lossy().into_owned());
    let cwd_ov = [rdir.as_os_str().to_os_string()];
    let (wt, indexed) =
        match RepoContext::resolve(git_bin, &[], &cwd_ov, None, &ConfigFacts::default()) {
            Some(r) => {
                let ok = !r.cfg.passthrough_only
                    && !r.cfg.index_off
                    && r.head_oid.is_some_and(|h| h != ZERO_OID);
                let idx = ok
                    .then(|| load_or_update_index(git_bin, &r, &[], false))
                    .flatten()
                    .map(|m| (m.num_commits(), m.file_len() as u64));
                (r.worktree_root, idx)
            }
            None => (None, None),
        };
    (name, wt, indexed, t0.elapsed().as_secs_f64() * 1000.0)
}
