//! Optional zero-dependency bridges to sibling Zen-suite tools (`ZenGrep` `zrg` and `ZenFind` `zf`).

use std::{
    env,
    ffi::OsStr,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::Receiver,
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

const ZRG_MARKER: &[u8] = b"zrg-warm";
const ZF_MARKER: &[u8] = b"ZFNIDX";
const MAX_MARKER_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_millis(2_500);
const PER_REPO_WARM_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_WARM_BUDGET: Duration = Duration::from_secs(30);
#[cfg(unix)]
const PRIV_SYS_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

type PipeRx = Receiver<(Vec<u8>, bool)>;

#[inline]
fn non_empty_env(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty())
}

#[inline]
fn default_envs(pairs: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static OsStr)> {
    pairs
        .iter()
        .filter(|&&(k, _)| env::var_os(k).is_none())
        .map(|&(k, v)| (k, OsStr::new(v)))
        .collect()
}

#[inline]
fn quiet_env(key: &'static str) -> Vec<(&'static str, &'static OsStr)> {
    default_envs(&[(key, "0")])
}

#[inline]
pub fn companions_disabled() -> bool {
    env::var_os("ZGIT_NO_COMPANIONS").is_some_and(|v| !v.is_empty() && v != "0")
}

fn is_trusted_executable_with_marker(p: &Path, marker: &[u8], privileged: bool) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Ok(f) = open_nonblocking_ro(p) else { return false };
    let Ok(meta) = f.metadata() else { return false };
    if !meta.is_file() || !(marker.len() as u64..=MAX_MARKER_SCAN_BYTES).contains(&meta.len()) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (mode, uid, bad_w) = (meta.mode(), meta.uid(), if privileged { 0o022 } else { 0o002 });
        if (mode & 0o111) == 0
            || (mode & bad_w) != 0
            || if privileged { uid != 0 } else { uid != crate::sys::euid() && uid != 0 }
        {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = privileged;

    let overlap = marker.len().saturating_sub(1);
    let (mut win, mut carry, mut total_read) = (vec![0u8; 65_536 + overlap], 0usize, 0u64);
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
    let (privileged, bin_name) = (is_privileged(), format!("{stem}{}", env::consts::EXE_SUFFIX));
    if !privileged {
        if let Some(ov) = env::var_os(override_env).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(ov);
            return (p.is_absolute() && is_trusted_executable_with_marker(&p, marker, false))
                .then_some(p);
        }
        if !non_empty_env("ZGIT_INSTALL_DIR") {
            let sib = env::current_exe()
                .ok()
                .and_then(|e| e.parent().filter(|p| p.is_absolute()).map(|p| p.join(&bin_name)));
            let home_bin = user_home_dir().map(|h| h.join(".local/bin").join(&bin_name));
            if let Some(c) = [sib, home_bin]
                .into_iter()
                .flatten()
                .find(|c| is_trusted_executable_with_marker(c, marker, false))
            {
                return Some(c);
            }
        }
        return env::var_os("PATH").and_then(|path_os| {
            env::split_paths(&path_os)
                .filter(|d| d.is_absolute())
                .map(|d| d.join(&bin_name))
                .find(|c| is_trusted_executable_with_marker(c, marker, false))
        });
    }
    #[cfg(unix)]
    for sys_dir in PRIV_SYS_DIRS {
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
    let rg_name = format!("rg{}", env::consts::EXE_SUFFIX);
    if is_privileged() {
        #[cfg(unix)]
        for sys_dir in PRIV_SYS_DIRS {
            let cand = Path::new(sys_dir).join(&rg_name);
            if cand.is_absolute() && is_executable_file(&cand) {
                return is_trusted_executable_with_marker(&cand, ZRG_MARKER, true);
            }
        }
        return false;
    }
    let Some(path_os) = env::var_os("PATH") else { return false };
    env::split_paths(&path_os)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(&rg_name))
        .find(|c| is_executable_file(c))
        .is_some_and(|c| is_trusted_executable_with_marker(&c, ZRG_MARKER, false))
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
    let (mut out, mut truncated, mut buf) = (Vec::new(), false, [0u8; 8192]);
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) if !truncated => {
                let rem = cap.saturating_sub(out.len());
                out.extend_from_slice(&buf[..n.min(rem)]);
                truncated = n > rem;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn spawn_pipe_reader<R: Read + Send + 'static>(name: &str, pipe: R, cap: usize) -> Option<PipeRx> {
    let (tx, rx) = std::sync::mpsc::channel();
    let f = move || drop(tx.send(drain_bounded_pipe(pipe, cap)));
    thread::Builder::new().name(name.into()).spawn(f).ok().map(|_| rx)
}

fn run_companion_bounded(
    bin: &Path,
    args: &[&OsStr],
    extra_envs: &[(&str, &OsStr)],
    timeout: Duration,
    max_out: usize,
    max_err: usize,
) -> Option<CompanionOutput> {
    if !bin.is_absolute() {
        return None;
    }
    let mut cmd = Command::new(bin);
    scrub_internal_zgit_env(&mut cmd);
    for k in "ZGIT_ZRG_BIN ZGIT_ZF_BIN ZGIT_NO_COMPANIONS ZGIT_ALLOW_COMPANION_FIX ZGIT_INSTALL_DIR ZGIT_CACHE_DIR"
        .split_whitespace()
    {
        cmd.env_remove(k);
    }
    cmd.env("ZGIT_NO_STATS", "1").args(args);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for &(k, v) in extra_envs {
        cmd.env(k, v);
    }
    configure_child_pre_exec(&mut cmd, true, true);

    #[cfg(unix)]
    let sig_guard = crate::guard::CompanionSignalGuard::arm();

    let mut child = cmd.spawn().ok()?;
    let (out_pipe, err_pipe) = (child.stdout.take()?, child.stderr.take()?);
    let Some(out_rx) = spawn_pipe_reader("zgit-comp-out", out_pipe, max_out) else {
        kill_child_group(&mut child);
        return None;
    };
    let Some(err_rx) = spawn_pipe_reader("zgit-comp-err", err_pipe, max_err) else {
        kill_child_group(&mut child);
        let _ = out_rx.recv_timeout(Duration::from_millis(100));
        return None;
    };
    let drain_short = || {
        let _ = out_rx.recv_timeout(Duration::from_millis(100));
        let _ = err_rx.recv_timeout(Duration::from_millis(100));
    };

    let (deadline, mut sleep_ms) = (Instant::now() + timeout, 2u64);
    let status_opt = loop {
        #[cfg(unix)]
        if let sig @ 1.. = crate::guard::take_forwarded_signal() {
            kill_child_group(&mut child);
            drain_short();
            drop(sig_guard);
            crate::guard::reraise_forwarded_signal(sig);
        }
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => {
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(rem.min(Duration::from_millis(sleep_ms)));
                sleep_ms = (sleep_ms * 2).min(15);
            }
            _ => {
                kill_child_group(&mut child);
                drain_short();
                break None;
            }
        }
    };

    #[cfg(unix)]
    {
        let sig = crate::guard::take_forwarded_signal();
        drop(sig_guard);
        if sig != 0 {
            drain_short();
            crate::guard::reraise_forwarded_signal(sig);
        }
    }

    let (st, wait) = (status_opt?, Duration::from_millis(500));
    let (stdout, out_trunc) = out_rx.recv_timeout(wait).ok()?;
    let (stderr, err_trunc) = err_rx.recv_timeout(wait).ok()?;
    Some(CompanionOutput { code: st.code(), stdout, stderr, truncated: out_trunc || err_trunc })
}

#[inline]
fn run_probe(b: &Path, a: &[&OsStr], e: &[(&str, &OsStr)], t: Duration) -> Option<CompanionOutput> {
    run_companion_bounded(b, a, e, t, 256 * 1024, 64 * 1024)
}

#[inline]
pub fn is_skipped_discovery_dir_name(nb: &[u8]) -> bool {
    nb.is_empty()
        || nb[0] == b'.'
        || "node_modules target vendor venv dist build worktrees __pycache__"
            .as_bytes()
            .split(u8::is_ascii_whitespace)
            .any(|w| w == nb)
}

fn is_valid_zenfind_repo(canon_base: &Path, repo_dir: &Path) -> bool {
    let Some(rel) = crate::sys::path_strip_prefix(repo_dir, canon_base) else { return false };
    let mut cur = canon_base.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(c) = comp else { return false };
        if is_skipped_discovery_dir_name(c.as_encoded_bytes())
            || (cur != canon_base && cur.join(".git").exists())
        {
            return false;
        }
        cur.push(c);
        if !cur.symlink_metadata().is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            return false;
        }
    }
    repo_dir.join(".git").exists()
}

/// Uses ZenFind (`zf`) to discover `.git` repos under `canon_base` with identical boundary rules.
pub fn discover_git_repos_via_zenfind(canon_base: &Path, out: &mut Vec<PathBuf>) -> bool {
    let Some(zf_bin) = find_zf_binary() else { return false };
    let (s, envs) = (OsStr::new, quiet_env("ZENFIND_TELEMETRY"));
    let args =
        [s("-0"), s("-n"), s("4096"), s("--in"), canon_base.as_os_str(), s("regex:^\\.git$")];
    let Some(res) =
        run_companion_bounded(&zf_bin, &args, &envs, PROBE_TIMEOUT, 2 * 1024 * 1024, 64 * 1024)
    else {
        return false;
    };
    if res.code != Some(0) || res.truncated || !res.stderr.is_empty() {
        return false;
    }

    let mut accepted = 0usize;
    for raw in res.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        if accepted >= 512 {
            break;
        }
        if let Some(repo_dir) = path_from_os_bytes(raw)
            .filter(|p| p.file_name() == Some(s(".git")))
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .filter(|d| is_valid_zenfind_repo(canon_base, d))
        {
            out.push(repo_dir);
            accepted += 1;
        }
    }
    true
}

fn is_ephemeral_scratch_path(p: &Path, st: Option<&Path>, tc: Option<&Path>) -> bool {
    if st.is_some_and(|s| crate::sys::path_starts_with(p, s))
        || tc.is_some_and(|c| crate::sys::path_starts_with(p, c))
    {
        return true;
    }
    let b = p.as_os_str().as_encoded_bytes();
    matches!(b, b"/tmp" | b"/var/tmp" | b"/private/tmp" | b"/private/var/tmp")
        || "/tmp/ /var/tmp/ /private/tmp/ /private/var/tmp/ /var/folders/ /private/var/folders/"
            .as_bytes()
            .split(u8::is_ascii_whitespace)
            .any(|q| b.starts_with(q))
        || contains_subslice(b, b"/.cache/scratch/")
}

/// Co-warms ZenGrep's `.zidx` catalog across `repo_dirs` unless `ZGIT_CACHE_DIR` is isolated.
pub fn cowarm_zengrep_repos(repo_dirs: &[PathBuf]) -> Option<usize> {
    let zrg_bin = find_zrg_binary()?;
    let explicit_zrg = non_empty_env("ZRG_CACHE_DIR");
    if non_empty_env("ZGIT_CACHE_DIR") && !explicit_zrg {
        return None;
    }

    let (raw_tmp, home_dir) = (env::temp_dir(), user_home_dir());
    let st = (raw_tmp.is_absolute()
        && raw_tmp.components().count() >= 4
        && !home_dir.as_deref().is_some_and(|h| crate::sys::path_eq(h, raw_tmp.as_path())))
    .then_some(raw_tmp);
    let tc = st.as_ref().and_then(|p| fs::canonicalize(p).ok()).map(crate::sys::strip_win_verbatim);
    let eligible: Vec<&Path> = repo_dirs
        .iter()
        .map(PathBuf::as_path)
        .filter(|d| {
            d.is_dir()
                && (explicit_zrg || !is_ephemeral_scratch_path(d, st.as_deref(), tc.as_deref()))
        })
        .collect();
    if eligible.is_empty() {
        return None;
    }

    let envs =
        default_envs(&[("ZRG_WATCH", "0"), ("ZRG_TELEMETRY", "0"), ("ZRG_BUILD_THREADS", "2")]);
    let (s, deadline, mut warmed) = (OsStr::new, Instant::now() + TOTAL_WARM_BUDGET, 0usize);
    for repo_dir in eligible {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let timeout = deadline.duration_since(now).min(PER_REPO_WARM_TIMEOUT);
        let argv = [s("--no-config"), s("--zrg-warm"), s("--"), repo_dir.as_os_str()];
        if let Some(res) = run_probe(&zrg_bin, &argv, &envs, timeout).filter(|r| r.code == Some(0))
        {
            warmed += String::from_utf8_lossy(&res.stdout)
                .lines()
                .filter(|l| l.trim_start().starts_with("Warmed "))
                .count();
        }
    }
    (warmed > 0).then_some(warmed)
}

fn find_json_key_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let (bytes, mut i, mut depth) = (json.as_bytes(), 0usize, 0usize);
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
                continue;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            b'"' => {}
            _ => {
                i += 1;
                continue;
            }
        }
        let (str_start, mut has_esc) = (i + 1, false);
        i += 1;
        while i < bytes.len() && bytes[i] != b'"' {
            if bytes[i] == b'\\' {
                has_esc = true;
                i = (i + 2).min(bytes.len());
            } else {
                i += 1;
            }
        }
        let raw_key = json.get(str_start..i)?;
        (i < bytes.len()).then_some(())?;
        i += 1;
        let j = i + bytes[i..].iter().take_while(|b| b.is_ascii_whitespace()).count();
        if depth >= 1 && bytes.get(j) == Some(&b':') && !has_esc && raw_key == key {
            let v = j + 1;
            return Some(
                &json[v + bytes[v..].iter().take_while(|b| b.is_ascii_whitespace()).count()..],
            );
        }
    }
    None
}

fn parse_json_u64_field(json: &str, key: &str) -> Option<u64> {
    let val_str = find_json_key_value(json, key)?;
    let n = val_str.bytes().take_while(u8::is_ascii_digit).count();
    (n > 0).then(|| val_str[..n].parse().ok()).flatten()
}

fn parse_json_bool_field(json: &str, key: &str) -> Option<bool> {
    let v = find_json_key_value(json, key)?;
    let (val, r) = v
        .strip_prefix("true")
        .map(|r| (true, r))
        .or_else(|| v.strip_prefix("false").map(|r| (false, r)))?;
    r.as_bytes().first().is_none_or(|b| b",}] \t\r\n".contains(b)).then_some(val)
}

fn summarize_zrg_repo_status(zrg: &Path, wt_opt: Option<&Path>, bare: bool) -> String {
    if bare {
        return "bare repository (working-tree index N/A)".to_string();
    }
    let Some(wt) = wt_opt else { return "installed".to_string() };
    let s = OsStr::new;
    let args = [s("--no-config"), s("--zrg-status"), s("--"), wt.as_os_str()];
    let Some(res) = run_probe(zrg, &args, &quiet_env("ZRG_TELEMETRY"), PROBE_TIMEOUT)
        .filter(|r| r.code == Some(0))
    else {
        return "installed".to_string();
    };
    for line in String::from_utf8_lossy(&res.stdout).lines() {
        if let Some((_, rhs)) =
            line.trim().strip_prefix("Target root:").and_then(|s| s.rsplit_once(" -> "))
        {
            let t = rhs.trim();
            return if t.ends_with(".zidx)")
                && let Some((b, _)) = t.rsplit_once(" at ")
            {
                format!("{b})")
            } else {
                t.to_string()
            };
        }
    }
    "installed".to_string()
}

fn summarize_zf_status(zf_bin: &Path) -> String {
    let args = [OsStr::new("status"), OsStr::new("--json")];
    let Some(res) = run_probe(zf_bin, &args, &quiet_env("ZENFIND_TELEMETRY"), PROBE_TIMEOUT)
        .filter(|r| r.code == Some(0))
    else {
        return "installed (daemon offline)".to_string();
    };
    let text = String::from_utf8_lossy(&res.stdout);
    let entries = parse_json_u64_field(&text, "entry_count");
    if parse_json_bool_field(&text, "daemon_online") == Some(false) {
        return if parse_json_bool_field(&text, "index_exists") == Some(false) {
            "daemon offline (no index yet)".to_string()
        } else if let Some(n) = entries {
            format!("daemon offline (direct mmap, {n} entries)")
        } else {
            "daemon offline".to_string()
        };
    }
    let Some(n) = entries else { return "daemon live".to_string() };
    let watcher = match parse_json_bool_field(&text, "active") {
        Some(true) => "live watcher active",
        Some(false) => "watcher idle",
        None => "indexed",
    };
    format!("daemon live ({n} entries, {watcher})")
}

/// Collects optional `ZenGrep` (`zrg`) and `ZenFind` (`zf`) lines for `zgit --doctor`.
pub fn collect_doctor_companion_lines(worktree_root: Option<&Path>, is_bare: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(b) = find_zrg_binary() {
        let rg =
            if path_rg_routes_to_zrg() { "PATH rg -> zrg" } else { "PATH rg not linked to zrg" };
        let st = summarize_zrg_repo_status(&b, worktree_root, is_bare);
        lines.push(format!("  companion zrg    : {} ({rg}; {st})", b.display()));
    }
    if let Some(b) = find_zf_binary() {
        let st = summarize_zf_status(&b);
        lines.push(format!("  companion zf     : {} ({st})", b.display()));
    }
    lines
}

fn run_audit_probe(bin: &Path, key: &'static str, fix: bool) -> Result<CompanionOutput, String> {
    let s = OsStr::new;
    let args: &[&OsStr] =
        if fix { &[s("--audit-agents"), s("--fix")] } else { &[s("--audit-agents")] };
    let disp = bin.display();
    let Some(res) = run_probe(bin, args, &quiet_env(key), Duration::from_secs(5)) else {
        return Err(format!("{disp} (probe timed out)"));
    };
    matches!(res.code, Some(0 | 1)).then_some(res).ok_or_else(|| format!("{disp} (installed)"))
}

fn summarize_zrg_agent_audit(zrg_bin: &Path, run_fix: bool) -> String {
    let disp = zrg_bin.display();
    let res = match run_audit_probe(zrg_bin, "ZRG_TELEMETRY", run_fix) {
        Ok(r) if !r.stdout.is_empty() => r,
        Ok(_) => return format!("{disp} (installed)"),
        Err(msg) => return msg,
    };
    let text = String::from_utf8_lossy(&res.stdout);
    let Some(paste_line) = text.lines().find_map(|l| l.trim().strip_prefix("paste:")) else {
        return format!("ACTIVE -> {disp}");
    };
    let (mut ok_cnt, mut path_ok, mut fixable, mut unwired) = (0usize, true, false, Vec::new());
    for tok in paste_line.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else { continue };
        if k == "simd" {
            continue;
        }
        if k == "path" {
            path_ok = v == "zrg";
            continue;
        }
        fixable |= matches!(v, "builtin" | "priv") || (k == "claude" && v == "stock");
        if v == "ok" {
            ok_cnt += 1;
        } else if !matches!(v, "off" | "none" | "absent") {
            unwired.push(tok);
        }
    }
    if unwired.is_empty() && path_ok {
        return format!("ACTIVE -> {disp} ({ok_cnt} agent(s) + PATH rg wired to zrg)");
    }
    let fix_helps = !run_fix && fixable;
    let mut detail = Vec::new();
    if !path_ok {
        detail.push(
            if fix_helps { "PATH rg unwired" } else { "prepend dir with rg -> zrg to PATH" }
                .to_string(),
        );
    }
    if !unwired.is_empty() {
        detail.push(unwired.join(", "));
    }
    let hint = if fix_helps { "; run `zgit --audit-agents --fix`" } else { "" };
    format!("PARTIAL -> {disp} ({}{hint})", detail.join("; "))
}

fn summarize_zf_agent_audit(zf_bin: &Path, run_fix: bool) -> String {
    let disp = zf_bin.display();
    let res = match run_audit_probe(zf_bin, "ZENFIND_TELEMETRY", run_fix) {
        Ok(r) => r,
        Err(msg) => return msg,
    };
    if res.stdout.is_empty() {
        return if String::from_utf8_lossy(&res.stderr).contains("zf-shim") {
            format!("PARTIAL -> {disp} (zf-shim not found next to zf or in ~/.local/bin)")
        } else {
            format!("{disp} (installed)")
        };
    }
    let text = String::from_utf8_lossy(&res.stdout);
    let online = text.contains("[LIVE]") || text.contains("[WARMING]");
    let dl = [("[LIVE]", "daemon live"), ("[WARMING]", "daemon warming")]
        .into_iter()
        .find_map(|(k, v)| text.contains(k).then_some(v))
        .unwrap_or("daemon offline");
    let shim_sec = text.split("Coding Agents:").next().unwrap_or(&text);
    let shimmed = shim_sec.lines().filter(|l| l.contains("[SHIMMED]")).count();
    let unwired = shim_sec.lines().filter(|l| l.contains("[UNWIRED]")).count();
    let (total, has_bypassed) = (shimmed + unwired, text.contains("[BYPASSED]"));
    let needs_fix = unwired > 0
        || ["[UNWIRED]", "[PARTIAL]", "Run `zf --audit-agents --fix`"]
            .iter()
            .any(|p| text.contains(p));
    if !needs_fix && !has_bypassed && shimmed > 0 {
        let (st, tail) = if online { ("ACTIVE", "") } else { ("PARTIAL", "; start zenfindd") };
        return format!(
            "{st} -> {disp} ({dl}, {shimmed}/{total} find/fd/plocate shim(s) wired{tail})"
        );
    }
    if !needs_fix && has_bypassed && shimmed > 0 {
        return format!(
            "PARTIAL -> {disp} ({dl}, {shimmed}/{total} shim(s) wired; shadowed find/fd in private agent bin dir)"
        );
    }
    if needs_fix && total > 0 {
        let tail = if run_fix { "manual check needed" } else { "run `zgit --audit-agents --fix`" };
        return format!("PARTIAL -> {disp} ({dl}, {shimmed}/{total} shim(s) wired; {tail})");
    }
    format!("{disp} ({dl})")
}

/// Audits (and optionally wires via `--fix`) companion `zrg` and `zf` agent shims when installed.
pub fn collect_agent_audit_companion_lines(fix: bool) -> Vec<String> {
    if companions_disabled() {
        return Vec::new();
    }
    let custom_install = non_empty_env("ZGIT_INSTALL_DIR");
    if custom_install && !(non_empty_env("ZGIT_ZRG_BIN") || non_empty_env("ZGIT_ZF_BIN")) {
        return Vec::new();
    }
    let allow_fix = fix
        && (!custom_install || env::var_os("ZGIT_ALLOW_COMPANION_FIX").is_some_and(|v| v == "1"));

    let mut lines = Vec::new();
    if let Some(b) = find_zrg_binary() {
        lines
            .push(format!("  companion zrg        : {}", summarize_zrg_agent_audit(&b, allow_fix)));
    }
    if let Some(b) = find_zf_binary() {
        lines.push(format!("  companion zf         : {}", summarize_zf_agent_audit(&b, allow_fix)));
    }
    lines
}
