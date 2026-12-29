//! Optional zero-dependency bridges to sibling Zen-suite tools:
//! - **ZenGrep (`zrg`):** synchronized working-tree trigram index warming (`--zrg-warm`),
//!   per-repo `.zidx` status in `--doctor`, and coding-agent `rg` wiring audit/fix in `--audit-agents`.
//! - **ZenFind (`zf`):** sub-millisecond zero-disk-walk deep `.git` repository discovery in
//!   `--cache --warm`, live `zenfindd` index/watcher status in `--doctor`, and `find`/`fd`/`plocate`
//!   shim audit/fix in `--audit-agents`.
//!
//! When neither binary is installed (or `ZGIT_NO_COMPANIONS=1` is set), every entry point returns
//! immediately with zero subprocess spawns and zero output changes.

use std::{
    env,
    ffi::OsStr,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{
    guard::{configure_child_pre_exec, scrub_internal_zgit_env},
    sys::{
        contains_subslice, is_executable_file, is_privileged, open_nonblocking_ro,
        path_from_os_bytes, user_home_dir,
    },
};

/// `.rodata` signature present in genuine `ZenGrep` (`zrg`) binaries (rejects plain `rg` or random shims).
const ZRG_MARKER: &[u8] = b"zrg-warm";
/// `.rodata` signature present in genuine `ZenFind` (`zf`) binaries (rejects unrelated `zf` fuzzy finders).
const ZF_MARKER: &[u8] = b"ZFNIDX";

const MAX_MARKER_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_millis(2_500);
const PER_REPO_WARM_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_WARM_BUDGET: Duration = Duration::from_secs(30);

#[inline]
pub fn companions_disabled() -> bool {
    env::var_os("ZGIT_NO_COMPANIONS").is_some_and(|v| !v.is_empty() && v != "0")
}

#[inline]
fn is_executable_file_candidate(p: &Path) -> bool {
    p.is_absolute() && is_executable_file(p)
}

fn is_trusted_executable_with_marker(p: &Path, marker: &[u8], privileged: bool) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Ok(f) = open_nonblocking_ro(p) else {
        return false;
    };
    let Ok(meta) = f.metadata() else { return false };
    if !meta.is_file() || meta.len() < marker.len() as u64 || meta.len() > MAX_MARKER_SCAN_BYTES {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode();
        let bad_write_bits = if privileged { 0o022 } else { 0o002 };
        if (mode & 0o111) == 0 || (mode & bad_write_bits) != 0 {
            return false;
        }
        let cur_euid = crate::sys::euid();
        if privileged {
            if meta.uid() != 0 {
                return false;
            }
        } else if meta.uid() != cur_euid && meta.uid() != 0 {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = privileged;

    // Stream in 64 KiB windows (with `marker.len() - 1` overlap) instead of `Mmap::map` so a
    // concurrently truncated/updated binary on Linux can never deliver `SIGBUS`.
    let overlap = marker.len().saturating_sub(1);
    let mut win = vec![0u8; 65_536 + overlap];
    let mut carry = 0usize;
    let mut total_read = 0u64;
    let mut reader = (&f).take(MAX_MARKER_SCAN_BYTES);
    loop {
        match reader.read(&mut win[carry..]) {
            Ok(0) => return false,
            Ok(n) => {
                total_read += n as u64;
                let filled = carry + n;
                if contains_subslice(&win[..filled], marker) {
                    return true;
                }
                if total_read >= MAX_MARKER_SCAN_BYTES {
                    return false;
                }
                let keep = overlap.min(filled);
                win.copy_within(filled - keep..filled, 0);
                carry = keep;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

fn find_companion_binary(stem: &str, override_env: &str, marker: &[u8]) -> Option<PathBuf> {
    if companions_disabled() {
        return None;
    }
    let privileged = is_privileged();
    let bin_name = format!("{stem}{}", env::consts::EXE_SUFFIX);

    if !privileged {
        if let Some(ov) = env::var_os(override_env)
            && !ov.is_empty()
        {
            let p = PathBuf::from(ov);
            return (p.is_absolute() && is_trusted_executable_with_marker(&p, marker, false))
                .then_some(p);
        }
        let custom_install = env::var_os("ZGIT_INSTALL_DIR").is_some_and(|v| !v.is_empty());
        if !custom_install {
            if let Ok(exe) = env::current_exe()
                && let Some(parent) = exe.parent()
                && parent.is_absolute()
            {
                let sib = parent.join(&bin_name);
                if is_trusted_executable_with_marker(&sib, marker, false) {
                    return Some(sib);
                }
            }
            if let Some(home_dir) = user_home_dir() {
                let local_cand = home_dir.join(".local/bin").join(&bin_name);
                if is_trusted_executable_with_marker(&local_cand, marker, false) {
                    return Some(local_cand);
                }
            }
        }
        if let Some(path_os) = env::var_os("PATH") {
            for dir in env::split_paths(&path_os) {
                if !dir.is_absolute() {
                    continue;
                }
                let cand = dir.join(&bin_name);
                if is_trusted_executable_with_marker(&cand, marker, false) {
                    return Some(cand);
                }
            }
        }
        return None;
    }

    #[cfg(unix)]
    for sys_dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
        let cand = Path::new(sys_dir).join(&bin_name);
        if is_trusted_executable_with_marker(&cand, marker, true) {
            return Some(cand);
        }
    }
    None
}

pub fn find_zrg_binary() -> Option<PathBuf> {
    find_companion_binary("zrg", "ZGIT_ZRG_BIN", ZRG_MARKER)
}

pub fn find_zf_binary() -> Option<PathBuf> {
    find_companion_binary("zf", "ZGIT_ZF_BIN", ZF_MARKER)
}

fn path_rg_routes_to_zrg() -> bool {
    let privileged = is_privileged();
    let rg_name = format!("rg{}", env::consts::EXE_SUFFIX);
    if privileged {
        #[cfg(unix)]
        for sys_dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
            let cand = Path::new(sys_dir).join(&rg_name);
            if is_executable_file_candidate(&cand) {
                return is_trusted_executable_with_marker(&cand, ZRG_MARKER, true);
            }
        }
        return false;
    }
    let Some(path_os) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_os) {
        if !dir.is_absolute() {
            continue;
        }
        let cand = dir.join(&rg_name);
        if is_executable_file_candidate(&cand) {
            return is_trusted_executable_with_marker(&cand, ZRG_MARKER, false);
        }
    }
    false
}

struct CompanionOutput {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

fn kill_child_group(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(pgid) = libc::pid_t::try_from(child.id())
        && pgid > 0
    {
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn drain_bounded_pipe<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if !truncated {
                    let rem = cap.saturating_sub(out.len());
                    if n <= rem {
                        out.extend_from_slice(&buf[..n]);
                    } else {
                        out.extend_from_slice(&buf[..rem]);
                        truncated = true;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn run_companion_bounded(
    bin: &Path,
    args: &[&OsStr],
    extra_envs: &[(&str, &OsStr)],
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Option<CompanionOutput> {
    if !bin.is_absolute() {
        return None;
    }
    let mut cmd = Command::new(bin);
    scrub_internal_zgit_env(&mut cmd);
    cmd.env_remove("ZGIT_ZRG_BIN")
        .env_remove("ZGIT_ZF_BIN")
        .env_remove("ZGIT_NO_COMPANIONS")
        .env_remove("ZGIT_ALLOW_COMPANION_FIX")
        .env_remove("ZGIT_INSTALL_DIR")
        .env_remove("ZGIT_CACHE_DIR")
        .env("ZGIT_NO_STATS", "1")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_envs {
        cmd.env(k, v);
    }
    configure_child_pre_exec(&mut cmd, true, true);

    #[cfg(unix)]
    let sig_guard = crate::guard::CompanionSignalGuard::arm();

    let mut child = cmd.spawn().ok()?;
    let out_pipe = child.stdout.take()?;
    let err_pipe = child.stderr.take()?;

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    if thread::Builder::new()
        .name("zgit-comp-out".into())
        .spawn(move || {
            let _ = out_tx.send(drain_bounded_pipe(out_pipe, max_stdout));
        })
        .is_err()
    {
        kill_child_group(&mut child);
        return None;
    }
    if thread::Builder::new()
        .name("zgit-comp-err".into())
        .spawn(move || {
            let _ = err_tx.send(drain_bounded_pipe(err_pipe, max_stderr));
        })
        .is_err()
    {
        kill_child_group(&mut child);
        let _ = out_rx.recv_timeout(Duration::from_millis(100));
        return None;
    }

    let deadline = Instant::now() + timeout;
    let mut sleep_ms = 2u64;
    let status_opt = loop {
        #[cfg(unix)]
        {
            let sig = crate::guard::take_forwarded_signal();
            if sig != 0 {
                kill_child_group(&mut child);
                let _ = out_rx.recv_timeout(Duration::from_millis(100));
                let _ = err_rx.recv_timeout(Duration::from_millis(100));
                drop(sig_guard);
                crate::guard::reraise_forwarded_signal(sig);
            }
        }
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_child_group(&mut child);
                    let _ = out_rx.recv_timeout(Duration::from_millis(100));
                    let _ = err_rx.recv_timeout(Duration::from_millis(100));
                    break None;
                }
                let rem = deadline.duration_since(now);
                thread::sleep(rem.min(Duration::from_millis(sleep_ms)));
                sleep_ms = (sleep_ms * 2).min(15);
            }
            Err(_) => {
                kill_child_group(&mut child);
                let _ = out_rx.recv_timeout(Duration::from_millis(100));
                let _ = err_rx.recv_timeout(Duration::from_millis(100));
                break None;
            }
        }
    };

    #[cfg(unix)]
    {
        let sig = crate::guard::take_forwarded_signal();
        if sig != 0 {
            let _ = out_rx.recv_timeout(Duration::from_millis(100));
            let _ = err_rx.recv_timeout(Duration::from_millis(100));
            drop(sig_guard);
            crate::guard::reraise_forwarded_signal(sig);
        }
        drop(sig_guard);
    }

    let st = status_opt?;
    let pipe_wait = Duration::from_millis(500);
    let (stdout, out_trunc) = out_rx.recv_timeout(pipe_wait).ok()?;
    let (stderr, err_trunc) = err_rx.recv_timeout(pipe_wait).ok()?;
    Some(CompanionOutput {
        code: st.code(),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
    })
}

#[inline]
pub fn is_skipped_discovery_dir_name(nb: &[u8]) -> bool {
    nb.is_empty()
        || nb[0] == b'.'
        || matches!(
            nb,
            b"node_modules"
                | b"target"
                | b"vendor"
                | b"venv"
                | b"dist"
                | b"build"
                | b"worktrees"
                | b"__pycache__"
        )
}

fn push_quiet_zenfind_telemetry<'a>(extra_envs: &mut Vec<(&'a str, &'a OsStr)>) {
    if env::var_os("ZENFIND_TELEMETRY").is_none() {
        extra_envs.push(("ZENFIND_TELEMETRY", OsStr::new("0")));
    }
}

/// Uses ZenFind (`zf`) when active on Linux to discover `.git` repositories under `canon_base`
/// at any directory depth without walking the filesystem, enforcing the exact same skip-list,
/// no-symlink, and outer-repository boundary rules as `discover_git_repos_bounded`.
pub fn discover_git_repos_via_zenfind(canon_base: &Path, out: &mut Vec<PathBuf>) -> bool {
    let Some(zf_bin) = find_zf_binary() else {
        return false;
    };
    let mut extra_envs: Vec<(&str, &OsStr)> = Vec::with_capacity(1);
    push_quiet_zenfind_telemetry(&mut extra_envs);
    let args = [
        OsStr::new("-0"),
        OsStr::new("-n"),
        OsStr::new("4096"),
        OsStr::new("--in"),
        canon_base.as_os_str(),
        OsStr::new("regex:^\\.git$"),
    ];
    let Some(res) = run_companion_bounded(
        &zf_bin,
        &args,
        &extra_envs,
        PROBE_TIMEOUT,
        2 * 1024 * 1024,
        64 * 1024,
    ) else {
        return false;
    };
    if res.code != Some(0) || res.truncated || !res.stderr.is_empty() {
        return false;
    }

    let mut accepted = 0usize;
    for raw in res.stdout.split(|&b| b == 0) {
        if accepted >= 512 {
            break;
        }
        if raw.is_empty() {
            continue;
        }
        let Some(git_entry) = path_from_os_bytes(raw) else {
            continue;
        };
        if git_entry.file_name() != Some(OsStr::new(".git")) {
            continue;
        }
        let Some(repo_dir) = git_entry.parent() else {
            continue;
        };
        let Ok(rel) = repo_dir.strip_prefix(canon_base) else {
            continue;
        };

        let mut valid = true;
        let mut cur = canon_base.to_path_buf();
        for comp in rel.components() {
            let Component::Normal(c) = comp else {
                valid = false;
                break;
            };
            if is_skipped_discovery_dir_name(c.as_encoded_bytes()) {
                valid = false;
                break;
            }
            if cur != canon_base && cur.join(".git").exists() {
                // Do not descend inside an already-discovered outer Git repository.
                valid = false;
                break;
            }
            cur.push(c);
            let Ok(meta) = cur.symlink_metadata() else {
                valid = false;
                break;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                valid = false;
                break;
            }
        }
        if valid && repo_dir.join(".git").exists() {
            out.push(repo_dir.to_path_buf());
            accepted += 1;
        }
    }
    true
}

fn is_ephemeral_scratch_path(
    p: &Path,
    sys_tmp: Option<&Path>,
    sys_tmp_canon: Option<&Path>,
) -> bool {
    if sys_tmp.is_some_and(|st| p.starts_with(st))
        || sys_tmp_canon.is_some_and(|tc| p.starts_with(tc))
    {
        return true;
    }
    let b = p.as_os_str().as_encoded_bytes();
    b.starts_with(b"/tmp/")
        || b == b"/tmp"
        || b.starts_with(b"/var/tmp/")
        || b == b"/var/tmp"
        || b.starts_with(b"/private/tmp/")
        || b == b"/private/tmp"
        || b.starts_with(b"/private/var/tmp/")
        || b == b"/private/var/tmp"
        || b.starts_with(b"/var/folders/")
        || b.starts_with(b"/private/var/folders/")
        || contains_subslice(b, b"/.cache/scratch/")
}

/// Co-warms ZenGrep's persistent `.zidx` trigram catalog (`zrg --no-config --zrg-warm`) across
/// `repo_dirs` when `zrg` is installed. Skipped automatically when `ZGIT_CACHE_DIR` is isolated
/// without an explicit `ZRG_CACHE_DIR` so hermetic `zgit` tests never touch `~/.cache/zrg`.
pub fn cowarm_zengrep_repos(repo_dirs: &[PathBuf]) -> Option<usize> {
    let zrg_bin = find_zrg_binary()?;
    let isolated_zgit_cache = env::var_os("ZGIT_CACHE_DIR").is_some_and(|v| !v.is_empty());
    let explicit_zrg_cache = env::var_os("ZRG_CACHE_DIR").is_some_and(|v| !v.is_empty());
    if isolated_zgit_cache && !explicit_zrg_cache {
        return None;
    }

    let raw_tmp = env::temp_dir();
    let home_dir = user_home_dir();
    let sys_tmp = (raw_tmp.is_absolute()
        && raw_tmp.components().count() >= 4
        && home_dir.as_deref().is_none_or(|h| h != raw_tmp))
    .then_some(raw_tmp);
    let sys_tmp_canon = sys_tmp.as_ref().and_then(|st| fs::canonicalize(st).ok());
    let eligible: Vec<&Path> = repo_dirs
        .iter()
        .map(PathBuf::as_path)
        .filter(|d| {
            d.is_dir()
                && (explicit_zrg_cache
                    || !is_ephemeral_scratch_path(d, sys_tmp.as_deref(), sys_tmp_canon.as_deref()))
        })
        .collect();
    if eligible.is_empty() {
        return None;
    }

    let mut extra_envs: Vec<(&str, &OsStr)> = Vec::with_capacity(3);
    if env::var_os("ZRG_WATCH").is_none() {
        extra_envs.push(("ZRG_WATCH", OsStr::new("0")));
    }
    if env::var_os("ZRG_TELEMETRY").is_none() {
        extra_envs.push(("ZRG_TELEMETRY", OsStr::new("0")));
    }
    if env::var_os("ZRG_BUILD_THREADS").is_none() {
        extra_envs.push(("ZRG_BUILD_THREADS", OsStr::new("2")));
    }

    let overall_deadline = Instant::now() + TOTAL_WARM_BUDGET;
    let mut warmed_total = 0usize;
    for repo_dir in eligible {
        let now = Instant::now();
        if now >= overall_deadline {
            break;
        }
        let timeout = overall_deadline
            .duration_since(now)
            .min(PER_REPO_WARM_TIMEOUT);
        let argv = [
            OsStr::new("--no-config"),
            OsStr::new("--zrg-warm"),
            OsStr::new("--"),
            repo_dir.as_os_str(),
        ];
        let Some(res) =
            run_companion_bounded(&zrg_bin, &argv, &extra_envs, timeout, 256 * 1024, 64 * 1024)
        else {
            continue;
        };
        if res.code != Some(0) {
            continue;
        }
        let reported = String::from_utf8_lossy(&res.stdout)
            .lines()
            .filter(|l| l.trim_start().starts_with("Warmed "))
            .count();
        warmed_total += reported;
    }
    (warmed_total > 0).then_some(warmed_total)
}

fn find_json_key_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let str_start = i + 1;
                i += 1;
                let mut has_esc = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        has_esc = true;
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        break;
                    } else {
                        i += 1;
                    }
                }
                if i >= bytes.len() {
                    return None;
                }
                let raw_key = &json[str_start..i];
                i += 1;
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if depth >= 1 && j < bytes.len() && bytes[j] == b':' && !has_esc && raw_key == key {
                    let mut v = j + 1;
                    while v < bytes.len() && bytes[v].is_ascii_whitespace() {
                        v += 1;
                    }
                    return Some(&json[v..]);
                }
                continue;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_json_u64_field(json: &str, key: &str) -> Option<u64> {
    let val_str = find_json_key_value(json, key)?;
    let digits_len = val_str.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    val_str[..digits_len].parse().ok()
}

fn parse_json_bool_field(json: &str, key: &str) -> Option<bool> {
    let val_str = find_json_key_value(json, key)?;
    let is_delim = |b: Option<u8>| {
        matches!(
            b,
            None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
        )
    };
    if let Some(rest) = val_str.strip_prefix("true")
        && is_delim(rest.as_bytes().first().copied())
    {
        Some(true)
    } else if let Some(rest) = val_str.strip_prefix("false")
        && is_delim(rest.as_bytes().first().copied())
    {
        Some(false)
    } else {
        None
    }
}

fn summarize_zrg_repo_status(
    zrg_bin: &Path,
    worktree_root: Option<&Path>,
    is_bare: bool,
) -> String {
    if is_bare {
        return "bare repository (working-tree index N/A)".to_string();
    }
    let Some(wt) = worktree_root else {
        return "installed".to_string();
    };
    let mut extra_envs: Vec<(&str, &OsStr)> = Vec::new();
    if env::var_os("ZRG_TELEMETRY").is_none() {
        extra_envs.push(("ZRG_TELEMETRY", OsStr::new("0")));
    }
    let args = [
        OsStr::new("--no-config"),
        OsStr::new("--zrg-status"),
        OsStr::new("--"),
        wt.as_os_str(),
    ];
    let Some(res) = run_companion_bounded(
        zrg_bin,
        &args,
        &extra_envs,
        PROBE_TIMEOUT,
        256 * 1024,
        64 * 1024,
    ) else {
        return "installed".to_string();
    };
    if res.code != Some(0) {
        return "installed".to_string();
    }
    let text = String::from_utf8_lossy(&res.stdout);
    for line in text.lines() {
        if let Some((_, rhs)) = line
            .trim()
            .strip_prefix("Target root:")
            .and_then(|s| s.rsplit_once(" -> "))
        {
            let trimmed = rhs.trim();
            let clean = if trimmed.ends_with(".zidx)")
                && let Some((before_at, _)) = trimmed.rsplit_once(" at ")
            {
                format!("{before_at})")
            } else {
                trimmed.to_string()
            };
            return clean;
        }
    }
    "installed".to_string()
}

fn summarize_zf_status(zf_bin: &Path) -> String {
    let mut extra_envs: Vec<(&str, &OsStr)> = Vec::with_capacity(1);
    push_quiet_zenfind_telemetry(&mut extra_envs);
    let args = [OsStr::new("status"), OsStr::new("--json")];
    let Some(res) = run_companion_bounded(
        zf_bin,
        &args,
        &extra_envs,
        PROBE_TIMEOUT,
        256 * 1024,
        64 * 1024,
    ) else {
        return "installed (daemon offline)".to_string();
    };
    if res.code != Some(0) {
        return "installed (daemon offline)".to_string();
    }
    let text = String::from_utf8_lossy(&res.stdout);
    if parse_json_bool_field(&text, "daemon_online") == Some(false) {
        if parse_json_bool_field(&text, "index_exists") == Some(false) {
            return "daemon offline (no index yet)".to_string();
        }
        if let Some(entries) = parse_json_u64_field(&text, "entry_count") {
            return format!("daemon offline (direct mmap, {entries} entries)");
        }
        return "daemon offline".to_string();
    }
    if let Some(entries) = parse_json_u64_field(&text, "entry_count") {
        let watcher = match parse_json_bool_field(&text, "active") {
            Some(true) => "live watcher active",
            Some(false) => "watcher idle",
            None => "indexed",
        };
        format!("daemon live ({entries} entries, {watcher})")
    } else {
        "daemon live".to_string()
    }
}

/// Prints optional `ZenGrep` (`zrg`) and `ZenFind` (`zf`) lines at the end of `zgit --doctor`
/// when either sibling tool is installed on the host.
pub fn collect_doctor_companion_lines(worktree_root: Option<&Path>, is_bare: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(zrg_bin) = find_zrg_binary() {
        let rg_route = if path_rg_routes_to_zrg() {
            "PATH rg -> zrg"
        } else {
            "PATH rg not linked to zrg"
        };
        let repo_st = summarize_zrg_repo_status(&zrg_bin, worktree_root, is_bare);
        lines.push(format!(
            "  companion zrg    : {} ({rg_route}; {repo_st})",
            zrg_bin.display()
        ));
    }
    if let Some(zf_bin) = find_zf_binary() {
        let zf_st = summarize_zf_status(&zf_bin);
        lines.push(format!(
            "  companion zf     : {} ({zf_st})",
            zf_bin.display()
        ));
    }
    lines
}

fn summarize_zrg_agent_audit(zrg_bin: &Path, run_fix: bool) -> String {
    let mut extra_envs: Vec<(&str, &OsStr)> = Vec::new();
    if env::var_os("ZRG_TELEMETRY").is_none() {
        extra_envs.push(("ZRG_TELEMETRY", OsStr::new("0")));
    }
    let args: &[&OsStr] = if run_fix {
        &[OsStr::new("--audit-agents"), OsStr::new("--fix")]
    } else {
        &[OsStr::new("--audit-agents")]
    };
    let Some(res) = run_companion_bounded(
        zrg_bin,
        args,
        &extra_envs,
        Duration::from_secs(5),
        256 * 1024,
        64 * 1024,
    ) else {
        return format!("{} (probe timed out)", zrg_bin.display());
    };
    if !matches!(res.code, Some(0 | 1)) || res.stdout.is_empty() {
        return format!("{} (installed)", zrg_bin.display());
    }
    let text = String::from_utf8_lossy(&res.stdout);
    if let Some(paste_line) = text.lines().find_map(|l| l.trim().strip_prefix("paste:")) {
        let mut ok_cnt = 0usize;
        let mut unwired: Vec<&str> = Vec::new();
        let mut path_ok = true;
        let mut fixable = false;
        for tok in paste_line.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            if k == "simd" {
                continue;
            }
            if k == "path" {
                path_ok = v == "zrg";
                continue;
            }
            if matches!(v, "builtin" | "priv") || (k == "claude" && v == "stock") {
                fixable = true;
            }
            if v == "ok" {
                ok_cnt += 1;
            } else if !matches!(v, "off" | "none" | "absent") {
                unwired.push(tok);
            }
        }
        if unwired.is_empty() && path_ok {
            return format!(
                "ACTIVE -> {} ({ok_cnt} agent(s) + PATH rg wired to zrg)",
                zrg_bin.display()
            );
        }
        let fix_helps = !run_fix && fixable;
        let mut detail = Vec::new();
        if !path_ok {
            if fix_helps {
                detail.push("PATH rg unwired".to_string());
            } else {
                detail.push("prepend dir with rg -> zrg to PATH".to_string());
            }
        }
        if !unwired.is_empty() {
            detail.push(unwired.join(", "));
        }
        if fix_helps {
            return format!(
                "PARTIAL -> {} ({}; run `zgit --audit-agents --fix`)",
                zrg_bin.display(),
                detail.join("; ")
            );
        }
        return format!("PARTIAL -> {} ({})", zrg_bin.display(), detail.join("; "));
    }
    format!("ACTIVE -> {}", zrg_bin.display())
}

fn summarize_zf_agent_audit(zf_bin: &Path, run_fix: bool) -> String {
    let mut extra_envs: Vec<(&str, &OsStr)> = Vec::with_capacity(1);
    push_quiet_zenfind_telemetry(&mut extra_envs);
    let args: &[&OsStr] = if run_fix {
        &[OsStr::new("--audit-agents"), OsStr::new("--fix")]
    } else {
        &[OsStr::new("--audit-agents")]
    };
    let Some(res) = run_companion_bounded(
        zf_bin,
        args,
        &extra_envs,
        Duration::from_secs(5),
        256 * 1024,
        64 * 1024,
    ) else {
        return format!("{} (probe timed out)", zf_bin.display());
    };
    if !matches!(res.code, Some(0 | 1)) {
        return format!("{} (installed)", zf_bin.display());
    }
    if res.stdout.is_empty() {
        if String::from_utf8_lossy(&res.stderr).contains("zf-shim") {
            return format!(
                "PARTIAL -> {} (zf-shim not found next to zf or in ~/.local/bin)",
                zf_bin.display()
            );
        }
        return format!("{} (installed)", zf_bin.display());
    }
    let text = String::from_utf8_lossy(&res.stdout);
    let daemon_online = text.contains("[LIVE]") || text.contains("[WARMING]");
    let daemon_label = if text.contains("[LIVE]") {
        "daemon live"
    } else if text.contains("[WARMING]") {
        "daemon warming"
    } else {
        "daemon offline"
    };
    let shim_sec = text.split("Coding Agents:").next().unwrap_or(&text);
    let shimmed = shim_sec.lines().filter(|l| l.contains("[SHIMMED]")).count();
    let unwired = shim_sec.lines().filter(|l| l.contains("[UNWIRED]")).count();
    let total = shimmed + unwired;
    let has_bypassed = text.contains("[BYPASSED]");
    let wiring_needs_fix = unwired > 0
        || text.contains("[UNWIRED]")
        || text.contains("[PARTIAL]")
        || text.contains("Run `zf --audit-agents --fix`");
    if !wiring_needs_fix && !has_bypassed && shimmed > 0 {
        if daemon_online {
            format!(
                "ACTIVE -> {} ({daemon_label}, {shimmed}/{total} find/fd/plocate shim(s) wired)",
                zf_bin.display()
            )
        } else {
            format!(
                "PARTIAL -> {} ({daemon_label}, {shimmed}/{total} find/fd/plocate shim(s) wired; start zenfindd)",
                zf_bin.display()
            )
        }
    } else if !wiring_needs_fix && has_bypassed && shimmed > 0 {
        format!(
            "PARTIAL -> {} ({daemon_label}, {shimmed}/{total} shim(s) wired; shadowed find/fd in private agent bin dir)",
            zf_bin.display()
        )
    } else if wiring_needs_fix && total > 0 {
        if run_fix {
            format!(
                "PARTIAL -> {} ({daemon_label}, {shimmed}/{total} shim(s) wired; manual check needed)",
                zf_bin.display()
            )
        } else {
            format!(
                "PARTIAL -> {} ({daemon_label}, {shimmed}/{total} shim(s) wired; run `zgit --audit-agents --fix`)",
                zf_bin.display()
            )
        }
    } else {
        format!("{} ({daemon_label})", zf_bin.display())
    }
}

/// Audits (and optionally wires via `--fix`) companion `ZenGrep` (`zrg`) and `ZenFind` (`zf`)
/// agent shims when present on the system. Skipped automatically when `ZGIT_INSTALL_DIR` is set
/// without explicit `ZGIT_ZRG_BIN` / `ZGIT_ZF_BIN` so prefix-scoped installs stay isolated.
pub fn collect_agent_audit_companion_lines(fix: bool) -> Vec<String> {
    if companions_disabled() {
        return Vec::new();
    }
    let custom_install = env::var_os("ZGIT_INSTALL_DIR").is_some_and(|v| !v.is_empty());
    let explicit_comp = env::var_os("ZGIT_ZRG_BIN").is_some_and(|v| !v.is_empty())
        || env::var_os("ZGIT_ZF_BIN").is_some_and(|v| !v.is_empty());
    if custom_install && !explicit_comp {
        return Vec::new();
    }
    let allow_fix = fix
        && (!custom_install || env::var_os("ZGIT_ALLOW_COMPANION_FIX").is_some_and(|v| v == "1"));

    let mut lines = Vec::new();
    if let Some(zrg_bin) = find_zrg_binary() {
        lines.push(format!(
            "  companion zrg        : {}",
            summarize_zrg_agent_audit(&zrg_bin, allow_fix)
        ));
    }
    if let Some(zf_bin) = find_zf_binary() {
        lines.push(format!(
            "  companion zf         : {}",
            summarize_zf_agent_audit(&zf_bin, allow_fix)
        ));
    }
    lines
}
