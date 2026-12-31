//! `ZenGit` (`zgit`) — Drop-in `git` accelerator & headless hang guard.

mod auth;
mod cli;
mod companions;
mod guard;
mod index;
mod log_engine;
mod needle;
mod odb;
mod plumbing;
mod regex_valid;
mod render;
mod self_update;
mod stats;
mod sys;
mod tools;
mod wrapper;

use std::{
    env,
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
};

use crate::{
    cli::{CacheAction, CommandRoute, LogPlan, MetaCmd, classify_invocation},
    guard::{
        direct_exec_git, run_empty_tree_diff_singleflight, run_git_supervised,
        set_unconfirmed_launcher_seen,
    },
    log_engine::execute_accelerated_log,
    plumbing::{try_accelerated_readonly_subcmd, try_fast_tiny_plumbing},
    tools::report_executed_route,
    wrapper::{
        ZGIT_SELF_MARKER, collect_ancestor_wrapper_bins, is_confirmed_stock_git,
        is_likely_wrapper_binary, is_unbroken_wrapper_chain, resolve_real_git_binary,
        tag_seen_bins,
    },
};

fn main() {
    std::hint::black_box(&ZGIT_SELF_MARKER);
    guard::normalize_sigchld();
    let raw_os: Vec<OsString> = env::args_os().collect();
    let argv0 = raw_os.first().cloned().unwrap_or_else(|| OsString::from("zgit"));
    let args = if raw_os.len() > 1 { &raw_os[1..] } else { &[] };

    let mut seen_bins: Vec<PathBuf> = env::var_os("ZGIT_SEEN_BINS")
        .and_then(|v| {
            let b = v.as_encoded_bytes();
            let eq = b.iter().position(|&c| c == b'=')?;
            let tag_pid: u32 = std::str::from_utf8(&b[..eq]).ok()?.parse().ok()?;
            if !is_unbroken_wrapper_chain(tag_pid) {
                return None;
            }
            let os_rest = unsafe { OsString::from_encoded_bytes_unchecked(b[eq + 1..].to_vec()) };
            Some(env::split_paths(&os_rest).collect())
        })
        .unwrap_or_default();
    let bypass = env::var_os("ZGIT_BYPASS").is_some();
    // Background children re-exec `current_exe()`, which is named `git` for copied/hardlinked shims.
    let invoked_as_zgit = env::var_os("ZGIT_REPORT_ROUTE_FILE").is_none()
        && (["ZGIT_AUTOWARM_CHILD", "ZGIT_AUTOUPDATE_CHILD"]
            .iter()
            .any(|k| env::var_os(k).is_some_and(|v| v == "1"))
            || Path::new(&argv0).file_name().is_some_and(|n| {
                let b = n.as_encoded_bytes();
                b == b"zgit" || b.eq_ignore_ascii_case(b"zgit.exe")
            }));
    let route = classify_invocation(args, invoked_as_zgit);
    if seen_bins.is_empty()
        && !bypass
        && let CommandRoute::ZgitMeta(meta) = &route
        && meta_never_runs_git(meta)
    {
        std::process::exit(tools::run_meta(meta.clone(), Path::new("git")));
    }

    let pre_resolved = if seen_bins.is_empty() {
        resolve_real_git_binary(&seen_bins).filter(|(p, _)| is_confirmed_stock_git(p))
    } else {
        None
    };
    let fast_stock_git = pre_resolved.is_some();
    if !fast_stock_git {
        collect_ancestor_wrapper_bins(&mut seen_bins);
    }
    if !seen_bins.is_empty() || env::var_os("ZGIT_SEEN_BINS").is_some() {
        unsafe {
            env::remove_var("ZGIT_SEEN_BINS");
        }
    }

    if seen_bins.len() >= 8 {
        let _ = writeln!(std::io::stderr(), "zgit: wrapper recursion limit exceeded");
        std::process::exit(127);
    }

    let (mut git_bin, mut from_path_search) = match pre_resolved
        .or_else(|| resolve_real_git_binary(&seen_bins))
    {
        Some(pair) => pair,
        None => {
            let _ =
                writeln!(std::io::stderr(), "zgit: could not locate real `git` executable on PATH");
            std::process::exit(127);
        }
    };

    if matches!(route, CommandRoute::ZgitMeta(_)) && !bypass {
        while !fast_stock_git
            && is_likely_wrapper_binary(&git_bin, from_path_search)
            && seen_bins.len() < 8
        {
            seen_bins.push(git_bin.clone());
            let Some(next) = resolve_real_git_binary(&seen_bins) else {
                break;
            };
            (git_bin, from_path_search) = next;
        }
        if let CommandRoute::ZgitMeta(meta) = route {
            std::process::exit(tools::run_meta(meta, &git_bin));
        }
    }

    if !fast_stock_git && is_likely_wrapper_binary(&git_bin, from_path_search) {
        seen_bins.push(git_bin.clone());
        let joined = tag_seen_bins(&seen_bins);
        report_executed_route("wrapper-hop");
        direct_exec_git(&git_bin, args, joined);
    }
    if !fast_stock_git && !is_confirmed_stock_git(&git_bin) {
        // Keep compiled launchers (`xcrun` stub, `cmd\git.exe`, custom C launchers) fully
        // accelerated while recording `git_bin` in `ZGIT_SEEN_BINS` and clearing `ZGIT_GIT_BIN`
        // so any launcher/trampoline that loops back into `zgit` breaks cleanly on hop 2.
        if !from_path_search {
            unsafe { env::remove_var("ZGIT_GIT_BIN") };
        }
        seen_bins.push(git_bin.clone());
        set_unconfirmed_launcher_seen(tag_seen_bins(&seen_bins));
    }
    if bypass {
        unsafe { env::remove_var("ZGIT_BYPASS") };
        report_executed_route("bypass");
        stats::record_exec_handoff(args, stats::CNT_BYPASS, stats::ROUTE_DIRECT_EXEC);
        direct_exec_git(&git_bin, args, None);
    }

    self_update::maybe_spawn_background_autoupdate();
    let t0 = std::time::Instant::now();
    let code = match route {
        CommandRoute::DirectExec => {
            report_executed_route("direct-exec");
            stats::record_exec_handoff(args, stats::CNT_DIRECT_EXEC, stats::ROUTE_DIRECT_EXEC);
            direct_exec_git(&git_bin, args, None)
        }
        CommandRoute::ZgitMeta(meta) => tools::run_meta(meta, &git_bin),
        CommandRoute::GuardedReadOnly { is_empty_tree_diff: true } => {
            if let Some(accel_code) = try_accelerated_readonly_subcmd(&git_bin, args) {
                let (cnt, rk) = recorded_route_pair(stats::CNT_GUARDED_RO, stats::ROUTE_GUARDED_RO);
                stats::record_completed(args, cnt, rk, t0.elapsed().as_micros() as u64, accel_code);
                accel_code
            } else {
                report_executed_route("singleflight-diff");
                let c = run_empty_tree_diff_singleflight(&git_bin, args);
                let (cnt, rk) = recorded_route_pair(stats::CNT_GUARDED_RO, stats::ROUTE_GUARDED_RO);
                stats::record_completed(args, cnt, rk, t0.elapsed().as_micros() as u64, c);
                c
            }
        }
        CommandRoute::GuardedReadOnly { is_empty_tree_diff: false } => {
            if let Some(accel_code) = try_accelerated_readonly_subcmd(&git_bin, args) {
                let (cnt, rk) = recorded_route_pair(stats::CNT_GUARDED_RO, stats::ROUTE_GUARDED_RO);
                stats::record_completed(args, cnt, rk, t0.elapsed().as_micros() as u64, accel_code);
                accel_code
            } else if let Some(fast_code) = try_fast_tiny_plumbing(&git_bin, args, fast_stock_git) {
                fast_code
            } else {
                report_executed_route("guarded-passthrough");
                let c = run_git_supervised(&git_bin, args, None);
                let (cnt, rk) = if stats::is_log_subcommand(args) {
                    (stats::CNT_GUARDED_FALLBACK, stats::ROUTE_GUARDED_FALLBACK)
                } else {
                    (stats::CNT_GUARDED_RO, stats::ROUTE_GUARDED_RO)
                };
                stats::record_completed(args, cnt, rk, t0.elapsed().as_micros() as u64, c);
                c
            }
        }
        CommandRoute::AcceleratedLog(plan) => {
            let c = is_short_single_path_log(&plan)
                .then(|| try_accelerated_readonly_subcmd(&git_bin, args))
                .flatten()
                .unwrap_or_else(|| execute_accelerated_log(&git_bin, args, *plan));
            let (cnt, rk) =
                recorded_route_pair(stats::CNT_GUARDED_FALLBACK, stats::ROUTE_GUARDED_FALLBACK);
            stats::record_completed(args, cnt, rk, t0.elapsed().as_micros() as u64, c);
            c
        }
    };
    std::process::exit(code);
}

/// Meta commands that answer from `zgit`'s own files, so locating stock `git` would be wasted work.
fn meta_never_runs_git(meta: &MetaCmd) -> bool {
    matches!(
        meta,
        MetaCmd::Help
            | MetaCmd::Invalid(_)
            | MetaCmd::Stats(_)
            | MetaCmd::Update(_)
            | MetaCmd::AutoUpdate(_)
            | MetaCmd::Cache(CacheAction::Status { .. } | CacheAction::Gc)
    )
}

/// `log -n <1..=8> -- <path>`: worth a bounded in-process tree walk before the index planner.
fn is_short_single_path_log(plan: &LogPlan) -> bool {
    plan.is_log()
        && !plan.has_pickaxe
        && !plan.has_grep
        && plan.pathspecs.len() == 1
        && plan.max_count.is_some_and(|n| (1..=8).contains(&n))
}

#[inline]
fn recorded_route_pair(default_cnt: usize, default_rk: u16) -> (usize, u16) {
    match tools::get_recorded_route_kind() {
        stats::ROUTE_ZERO_HIT_FAST => (stats::CNT_ZERO_HIT_FAST, stats::ROUTE_ZERO_HIT_FAST),
        stats::ROUTE_ACCEL_LOG => (stats::CNT_ACCEL_LOG, stats::ROUTE_ACCEL_LOG),
        stats::ROUTE_INPROC_PLUMBING => (stats::CNT_INPROC_PLUMB, stats::ROUTE_INPROC_PLUMBING),
        stats::ROUTE_SF_FOLLOWER => (stats::CNT_SF_FOLLOWER, stats::ROUTE_SF_FOLLOWER),
        stats::ROUTE_SF_LEADER => (stats::CNT_SF_LEADER, stats::ROUTE_SF_LEADER),
        _ => (default_cnt, default_rk),
    }
}
