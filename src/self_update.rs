//! Zero-dependency GitHub Releases self-update and 24h background auto-update (on by default).
//!
//! System `curl` / `tar` (or PowerShell) only move bytes. This module checks the full SHA-256 against
//! the release's `SHA256SUMS`, refuses links and unsafe paths before unpacking, proves the new binary
//! runs, and only then swaps it in atomically. Staging lives in the private cache dir, never `/tmp`.

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    sys::{
        LockTry, atomic_write_private, cache_root_dir, create_private_dir_all, env_path,
        is_safe_cache_path, modified_within, open_private_rw, read_bounded_regular_file,
        sha256_file_hex, strip_win_verbatim, try_lock_exclusive_status, user_home_dir,
    },
    tools::VERSION,
};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const STAMP: &str = "autoupdate.stamp";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
pub(crate) const STALE_AFTER: Duration = Duration::from_secs(600);
const EXE: &str = env::consts::EXE_SUFFIX;
const CURL: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

/// Published builds; `-gnu` precedes `-musl` so the static build is the fallback.
const RELEASE_TARGETS: &str = "
    x86_64-unknown-linux-gnu x86_64-unknown-linux-musl
    aarch64-unknown-linux-gnu aarch64-unknown-linux-musl
    x86_64-apple-darwin aarch64-apple-darwin x86_64-pc-windows-msvc aarch64-pc-windows-msvc";

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

fn env_bool(key: &str) -> Option<bool> {
    parse_bool(&env::var_os(key)?.to_string_lossy())
}

fn zgit_config_dir() -> Option<PathBuf> {
    if let Some(dir) = env_path("ZGIT_CONFIG_DIR").filter(|p| is_safe_cache_path(p)) {
        return Some(dir);
    }
    #[cfg(windows)]
    if let Some(appdata) = env_path("APPDATA").filter(|p| p.is_absolute()) {
        return Some(appdata.join("zgit"));
    }
    let xdg = env_path("XDG_CONFIG_HOME").filter(|p| p.is_absolute());
    Some(xdg.or_else(|| Some(user_home_dir()?.join(".config")))?.join("zgit"))
}

pub(crate) fn autoupdate_config_path() -> Option<PathBuf> {
    Some(zgit_config_dir()?.join("autoupdate"))
}

/// Whether background updates are on, and which setting decided it. A missing config file means on;
/// one that exists but cannot be understood means off, since it was most likely meant to opt out.
fn autoupdate_policy() -> (bool, &'static str) {
    if env_bool("ZGIT_NO_AUTO_UPDATE") == Some(true) {
        return (false, "ZGIT_NO_AUTO_UPDATE");
    }
    if let Some(on) = env_bool("ZGIT_AUTO_UPDATE") {
        return (on, "ZGIT_AUTO_UPDATE");
    }
    let Some(cfg) = autoupdate_config_path() else { return (false, "no config directory") };
    match read_bounded_regular_file(&cfg, 256) {
        Ok(raw) => match parse_bool(&String::from_utf8_lossy(&raw)) {
            Some(on) => (on, "config file"),
            None => (false, "unrecognized config file"),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => (true, "default"),
        Err(_) => (false, "unreadable config file"),
    }
}

pub(crate) fn is_autoupdate_enabled() -> bool {
    autoupdate_policy().0
}

fn lower_slash_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_ascii_lowercase()
}

pub(crate) fn is_package_managed_binary(exe: &Path) -> bool {
    const PREFIXES: &str = "/nix/store/ /opt/homebrew/ /usr/bin/ /bin/ /sbin/ /usr/sbin/";
    const PARTS: &str = "/cellar/ /.cargo/bin/ /cargo/bin/ /scoop/apps/ /scoop/shims/ /chocolatey/ \
        /microsoft/winget/";
    let canon = strip_win_verbatim(fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf()));
    let s = lower_slash_path(&canon);
    if PREFIXES.split_ascii_whitespace().any(|p| s.starts_with(p))
        || PARTS.split_ascii_whitespace().any(|p| s.contains(p))
    {
        return true;
    }
    // `cargo install --root <custom>` writes `<root>/.crates.toml` alongside `<root>/bin/zgit`.
    canon
        .parent()
        .and_then(Path::parent)
        .and_then(|root| read_bounded_regular_file(&root.join(".crates.toml"), 262_144).ok())
        .is_some_and(|raw| String::from_utf8_lossy(&raw).contains("zengit "))
}

/// Matches `target/release/`, `target/debug/`, `target/<triple>/release/`, and custom `CARGO_TARGET_DIR`.
fn is_build_artifact(exe: &Path) -> bool {
    if lower_slash_path(exe)
        .split_once("/target/")
        .is_some_and(|(_, r)| r.contains("debug/") || r.contains("release/"))
    {
        return true;
    }
    exe.parent().is_some_and(|p| p.join("deps").is_dir() && p.join(".fingerprint").is_dir())
}

pub(crate) fn doctor_autoupdate_summary(exe: &Path) -> String {
    if is_package_managed_binary(exe) {
        return "off (installed by a package manager; update through it)".into();
    }
    if is_build_artifact(exe) {
        return "off (local build output)".into();
    }
    let (on, why) = autoupdate_policy();
    if on {
        format!("on ({why}; checks GitHub Releases every 24h, `zgit --auto-update off` to stop)")
    } else {
        format!("off ({why}; `zgit --auto-update on` to enable)")
    }
}

/// `zgit --auto-update [on|off|status]`. Errors carry the process exit code.
pub(crate) fn run_autoupdate_cli(args: &[OsString]) -> Result<String, (i32, String)> {
    const USAGE: &str = "usage: zgit --auto-update [on | off | status]";
    let mode = match args {
        [] => "status".into(),
        [one] => one.to_string_lossy(),
        _ => return Err((2, USAGE.into())),
    };
    let cfg = autoupdate_config_path()
        .ok_or_else(|| (1, "cannot resolve a config directory (is HOME set?)".to_string()))?;
    let shown = cfg.display();
    let on = match mode.as_ref() {
        "on" => true,
        "off" => false,
        "status" => {
            let exe = env::current_exe().unwrap_or_default();
            let exe = strip_win_verbatim(fs::canonicalize(&exe).unwrap_or(exe));
            let state = doctor_autoupdate_summary(&exe);
            return Ok(format!("zgit auto-update: {state}\n  config file: {shown}"));
        }
        _ => return Err((2, USAGE.into())),
    };
    let body: &[u8] = if on { b"on\n" } else { b"off\n" };
    cfg.parent()
        .map_or(Ok(()), create_private_dir_all)
        .and_then(|()| atomic_write_private(&cfg, "cfg", body, false))
        .map_err(|e| (1, format!("cannot write {shown}: {e}")))?;
    if let Some(root) = cache_root_dir().filter(|_| on) {
        let _ = fs::remove_file(root.join(STAMP)); // check on the next `git` call
    }
    let mut msg = format!("zgit auto-update turned {} ({shown})", mode.as_ref());
    let (effective, why) = autoupdate_policy();
    if effective != on {
        let _ = write!(msg, "\nnote: {why} is set in this environment and overrides it");
    }
    Ok(msg)
}

fn touch_stamp(root: &Path) -> io::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    atomic_write_private(&root.join(STAMP), "stamp", format!("{now}\n").as_bytes(), false)
}

/// Lets exactly one process per 24h through, even when many `git` calls start together.
/// Returns the held lock file so concurrent callers observe `Contended` with zero unlinks.
fn claim_daily_slot(root: &Path) -> Option<fs::File> {
    create_private_dir_all(root).ok()?;
    let lock = open_private_rw(&root.join("autoupdate.lock"), false).ok()?;
    match try_lock_exclusive_status(&lock) {
        LockTry::Acquired => {}
        LockTry::Contended | LockTry::Unsupported => return None,
    }
    // Recheck under the lock: another process may have claimed the slot since the caller looked.
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || touch_stamp(root).is_err()
    {
        return None;
    }
    Some(lock)
}

/// The running executable, when a background update may replace it.
fn background_updatable_exe() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe = strip_win_verbatim(fs::canonicalize(&exe).unwrap_or(exe));
    if is_build_artifact(&exe) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let dir = std::ffi::CString::new(exe.parent()?.as_os_str().as_bytes()).ok()?;
        // The owner check keeps `sudo git` from leaving root-owned binaries in a user's folder.
        if fs::metadata(&exe).ok()?.uid() != crate::sys::euid()
            || unsafe { libc::access(dir.as_ptr(), libc::W_OK) } != 0
        {
            return None;
        }
    }
    Some(exe)
}

/// Starts a detached `--update --quiet-auto` at most once per 24h and never waits for it.
pub(crate) fn maybe_spawn_background_autoupdate() {
    const SKIP_ENV: &str = "CI RUST_TEST_THREADS NEXTEST NEXTEST_RUN_ID CARGO_MANIFEST_DIR \
        ZGIT_BYPASS ZGIT_REPORT_ROUTE_FILE ZGIT_AUTOWARM_CHILD ZGIT_AUTOUPDATE_CHILD";
    if cfg!(test) || cfg!(not(any(unix, windows))) {
        return;
    }
    let Some(root) = cache_root_dir() else { return };
    // The stamp comes first: on almost every call this one `stat` is the whole cost.
    if modified_within(&root.join(STAMP), CHECK_INTERVAL) == Some(true)
        || SKIP_ENV.split_ascii_whitespace().any(|k| env::var_os(k).is_some())
    {
        return;
    }
    if !is_autoupdate_enabled() || env::current_exe().is_ok_and(|e| is_package_managed_binary(&e)) {
        // Remember a lasting "no" for a day, so later calls need only the `stat`.
        if env_bool("ZGIT_NO_AUTO_UPDATE") != Some(true) && env_bool("ZGIT_AUTO_UPDATE").is_none() {
            let _ = claim_daily_slot(&root);
        }
        return;
    }
    let Some(exe) = background_updatable_exe() else {
        if !env::current_exe().is_ok_and(|e| is_build_artifact(&e)) {
            let _ = claim_daily_slot(&root);
        }
        return;
    };
    let Some(_slot_lock) = claim_daily_slot(&root) else {
        return;
    };
    let mut cmd = Command::new(exe);
    crate::guard::scrub_internal_zgit_env(&mut cmd);
    cmd.current_dir(&root);
    cmd.env("ZGIT_AUTOUPDATE_CHILD", "1").env("ZGIT_NO_AUTOWARM", "1").env("ZGIT_NO_STATS", "1");
    cmd.args(["--update", "--quiet-auto"]);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                crate::guard::restore_file_size_signal();
                crate::sys::close_extra_fds_from(3);
                let _ = libc::setsid();
                Ok(())
            });
        }
        let _ = cmd.spawn();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0800_0000 | 0x0000_0200);
        crate::sys::spawn_without_std_handle_inherit(&mut cmd);
    }
}

/// Numbers sort below words, as semver wants.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PreIdent {
    Number(u64),
    Word(String),
}

/// Compares field by field, so a pre-release sorts below its release.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SemverKey {
    core: [u64; 3],
    is_release: bool,
    pre: Vec<PreIdent>,
}

fn parse_semver(raw: &str) -> Option<SemverKey> {
    let idents_ok = |s: &str| {
        s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let t = raw.strip_prefix('v').unwrap_or(raw);
    let (rest, build) = t.split_once('+').map_or((t, None), |(r, b)| (r, Some(b)));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    if t.len() > 64 || [build, pre].into_iter().flatten().any(|s| !idents_ok(s)) {
        return None;
    }
    let nums = core.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;
    let ident = |s: &str| s.parse().map_or_else(|_| PreIdent::Word(s.into()), PreIdent::Number);
    let pre_idents = pre.map_or_else(Vec::new, |p| p.split('.').map(ident).collect());
    Some(SemverKey { core: nums.try_into().ok()?, is_release: pre.is_none(), pre: pre_idents })
}

/// The semver grammar admits only `[0-9A-Za-z.+-]` with no empty parts, so a valid tag is also safe
/// inside URLs and file names.
fn is_valid_release_tag(tag: &str) -> bool {
    parse_semver(tag).is_some()
}

fn lookup_expected_sha256(sums: &str, archive: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, file) = line.trim().split_once([' ', '\t'])?;
        let hit = file.trim_start_matches([' ', '\t', '*']) == archive
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit());
        hit.then(|| hash.to_ascii_lowercase())
    })
}

/// Value of the `"tag_name"` key. Quotes inside JSON strings are escaped, so release notes that
/// mention the key cannot match.
fn extract_json_tag_name(json: &str) -> Option<&str> {
    json.split("\"tag_name\"").skip(1).find_map(|rest| {
        let val = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        val.split_once('"').map(|(tag, _)| tag).filter(|t| is_valid_release_tag(t))
    })
}

fn extract_tag_from_url(url: &str) -> Option<&str> {
    let (_, tag) = url.trim().split(['?', '#']).next()?.rsplit_once("/releases/tag/")?;
    Some(tag.trim_end_matches('/')).filter(|t| is_valid_release_tag(t))
}

#[cfg(any(not(windows), test))]
fn is_safe_archive_entry(entry: &str) -> bool {
    !entry.is_empty()
        && !entry.starts_with(['/', '\\', ' '])
        && !entry.contains(':')
        && !entry.bytes().any(|b| b < 0x20)
        && !entry.split(['/', '\\']).any(|seg| seg.trim() == "..")
}

fn release_targets() -> Result<Vec<&'static str>, String> {
    let (os, mut arch) = (env::consts::OS, env::consts::ARCH);
    // An Intel build under Rosetta moves to the native Apple Silicon build.
    let arm_flag = ["-n", "hw.optional.arm64"];
    if (os, arch) == ("macos", "x86_64")
        && run(Command::new("/usr/sbin/sysctl").args(arm_flag)).is_some_and(|o| o.trim() == "1")
    {
        arch = "aarch64";
    }
    let native = match os {
        "linux" if cfg!(target_env = "musl") => format!("{arch}-unknown-linux-musl"),
        "linux" => format!("{arch}-unknown-linux-"),
        "macos" => format!("{arch}-apple-darwin"),
        _ => format!("{arch}-pc-{os}-msvc"),
    };
    let want = env::var("ZGIT_UPDATE_TARGET").unwrap_or(native);
    let all = RELEASE_TARGETS.split_ascii_whitespace();
    let hits: Vec<_> = all.filter(|t| t.starts_with(want.trim())).collect();
    if hits.is_empty() || want.trim().is_empty() {
        return Err(format!("no prebuilt release for '{want}'; build from source"));
    }
    Ok(hits)
}

/// Runs a helper to completion; `Some(stdout)` only on success.
fn run(cmd: &mut Command) -> Option<String> {
    let out =
        cmd.env("LC_ALL", "C").env_remove("TAR_OPTIONS").stdin(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn powershell(script: &str) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    cmd
}

/// Downloads over HTTPS only. `file://` exists for offline tests.
fn download(url: &str, dest: &Path) -> Result<(), String> {
    // `--https-only` also makes BusyBox `wget` refuse to run: it may not check certificates.
    const TOOLS: [(bool, &str, &str); 4] = [
        (true, CURL, "-fsSL --proto =https --tlsv1.2 --connect-timeout 10 --max-time 180 -o"),
        (cfg!(unix), "wget", "-q --https-only -T 30 -O"),
        (cfg!(any(target_os = "freebsd", target_os = "dragonfly")), "fetch", "-q -T 30 -o"),
        (cfg!(target_os = "openbsd"), "ftp", "-V -o"),
    ];
    if let Some(after_scheme) = url.strip_prefix("file://") {
        let local: String = if cfg!(windows) {
            if let Some(rest) = after_scheme.strip_prefix('/') {
                if rest.starts_with('/') {
                    format!("//{}", rest.trim_start_matches('/'))
                } else {
                    rest.to_owned()
                }
            } else {
                format!("//{after_scheme}")
            }
        } else {
            after_scheme.strip_prefix("localhost").unwrap_or(after_scheme).to_owned()
        };
        return fs::copy(&local, dest).map(drop).map_err(|e| format!("cannot read {local}: {e}"));
    }
    if !url.starts_with("https://") {
        return Err(format!("refusing non-HTTPS update URL: {url}"));
    }
    let fetched = TOOLS.into_iter().filter(|t| t.0).any(|(_, tool, args)| {
        let args = args.split_ascii_whitespace();
        run(Command::new(tool).args(args).arg(dest).arg(url)).is_some()
    });
    #[cfg(windows)]
    let fetched = fetched
        || {
            const PS_GET: &str = r"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -Uri $env:ZGIT_UPD_URL -OutFile $env:ZGIT_UPD_OUT";
            run(powershell(PS_GET).env("ZGIT_UPD_URL", url).env("ZGIT_UPD_OUT", dest)).is_some()
        };
    if fetched { Ok(()) } else { Err(format!("download failed: {url}")) }
}

fn latest_release_tag(staging: &Path) -> Result<String, String> {
    if let Ok(tag) = env::var("ZGIT_UPDATE_LATEST_TAG") {
        let tag = Some(tag.trim().to_owned()).filter(|t| is_valid_release_tag(t));
        return tag.ok_or_else(|| "ZGIT_UPDATE_LATEST_TAG is not a valid release tag".into());
    }
    // The web redirect has no API rate limit, so it goes first.
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut head = Command::new(CURL);
    head.args(["-fsSLI", "--proto", "=https", "--tlsv1.2", "--max-time", "20", "-o", null]);
    head.args(["-w", "%{url_effective}"]).arg(format!("{REPO_URL}/releases/latest"));
    if let Some(tag) = run(&mut head).as_deref().and_then(extract_tag_from_url) {
        return Ok(tag.to_owned());
    }
    let api = REPO_URL.replace("https://github.com/", "https://api.github.com/repos/");
    let json = staging.join("latest.json");
    download(&format!("{api}/releases/latest"), &json)?;
    let body = fs::read(&json).map_err(|e| e.to_string())?;
    extract_json_tag_name(&String::from_utf8_lossy(&body))
        .map(str::to_owned)
        .ok_or_else(|| "GitHub returned no usable release tag".into())
}

/// Private scratch folder, removed however the update ends.
struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(windows)]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    const PS_UNZIP: &str = r"$ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [System.IO.Compression.ZipFile]::OpenRead($env:ZGIT_UPD_ZIP)
        try { foreach ($e in $z.Entries) {
            if ($e.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') { throw 'unsafe entry' }
        } } finally { $z.Dispose() }
        [System.IO.Compression.ZipFile]::ExtractToDirectory($env:ZGIT_UPD_ZIP, $env:ZGIT_UPD_DEST)";
    run(powershell(PS_UNZIP).env("ZGIT_UPD_ZIP", archive).env("ZGIT_UPD_DEST", dest))
        .map(drop)
        .ok_or_else(|| "refusing release archive: unsafe entries or corrupt zip".into())
}

#[cfg(not(windows))]
fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    let list = |flags: &str| {
        run(Command::new("tar").arg(flags).arg(archive))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "release archive is corrupt or `tar` is unavailable".to_string())
    };
    if !list("-tvzf")?.lines().all(|l| l.starts_with(['-', 'd'])) {
        return Err("refusing release archive: it contains links or special files".into());
    }
    if !list("-tzf")?.lines().all(is_safe_archive_entry) {
        return Err("refusing release archive: it contains unsafe paths".into());
    }
    run(Command::new("tar").arg("-xzf").arg(archive).arg("-C").arg(dest))
        .map(drop)
        .ok_or_else(|| "cannot unpack release archive".into())
}

fn only_files_and_dirs(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut rd| {
        rd.all(|ent| {
            ent.and_then(|e| Ok((e.file_type()?, e.path())))
                .is_ok_and(|(t, p)| t.is_file() || (t.is_dir() && only_files_and_dirs(&p)))
        })
    })
}

/// Downloads, verifies, and unpacks one target. The outer error is final (network, checksum, or unsafe
/// archive); the inner one means this build is missing or cannot run here, so another may.
fn stage_target(
    (base, ver, target): (&str, &str, &str),
    sums: &str,
    staging: &Path,
) -> Result<Result<PathBuf, String>, String> {
    let stem = format!("zengit-{ver}-{target}");
    let name = format!("{stem}.{}", if target.contains("windows") { "zip" } else { "tar.gz" });
    let Some(want) = lookup_expected_sha256(sums, &name) else {
        return Ok(Err(format!("SHA256SUMS has no entry for {name}")));
    };
    let (archive, unpacked) = (staging.join(&name), staging.join(target));
    download(&format!("{base}/{name}"), &archive)?;
    let got = sha256_file_hex(&archive).map_err(|e| format!("cannot read {name}: {e}"))?;
    if got != want {
        return Err(format!("SHA-256 mismatch for {name}: expected {want}, got {got}"));
    }
    create_private_dir_all(&unpacked).map_err(|e| e.to_string())?;
    unpack_archive(&archive, &unpacked)?;
    if !only_files_and_dirs(&unpacked) {
        return Err(format!("refusing {name}: it unpacked links or special files"));
    }
    let bin = unpacked.join(&stem).join(format!("zgit{EXE}"));
    if !bin.is_file() {
        return Err(format!("{name} has no zgit{EXE}"));
    }
    let mut probe = Command::new(&bin);
    crate::guard::scrub_internal_zgit_env(&mut probe);
    let runs = run(probe.arg("--zgit-version")).is_some();
    Ok(if runs { Ok(bin) } else { Err(format!("the {target} build does not run here")) })
}

/// Clears replaced Windows binaries that were still running, and copies a killed updater left behind.
fn sweep_retired_binaries(dir: &Path) {
    const OURS: &str =
        ".zgit.new. .git.new. .zgit.exe.new. .git.exe.new. zgit.exe.old. git.exe.old.";
    for ent in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if OURS.split_ascii_whitespace().any(|o| o == stem)
            && modified_within(&ent.path(), STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

/// Copies `src` beside `dir/name`, flushes it to disk, and renames it into place.
fn replace_binary(src: &Path, dir: &Path, name: &str) -> Result<(), String> {
    let (dst, pid) = (dir.join(name), std::process::id());
    let tmp = dir.join(format!(".{name}.new.{pid}"));
    let _ = fs::remove_file(&tmp);
    #[cfg(windows)]
    let rename_retry = |from: &Path, to: &Path| -> io::Result<()> {
        let is_busy = |e: &io::Error| {
            e.kind() == ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5 | 32))
        };
        for delay_ms in [0u64, 5, 15, 40] {
            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(e) if is_busy(&e) && delay_ms < 40 => continue,
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    };
    let swap = || -> io::Result<()> {
        fs::copy(src, &tmp)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
        // Windows cannot overwrite a running program, but it can rename one out of the way.
        #[cfg(windows)]
        if dst.exists() {
            let old = dir.join(format!("{name}.old.{pid}"));
            let _ = fs::remove_file(&old);
            rename_retry(&dst, &old)?;
            if let Err(e) = rename_retry(&tmp, &dst) {
                if !dst.exists() {
                    let _ = rename_retry(&old, &dst);
                }
                return Err(e);
            }
            let _ = fs::remove_file(&old);
            return Ok(());
        }
        #[cfg(windows)]
        return rename_retry(&tmp, &dst);
        #[cfg(not(windows))]
        fs::rename(&tmp, &dst)
    };
    swap().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dst.display())
    })
}

fn install_dir(force: bool) -> Result<PathBuf, String> {
    if let Some(dir) = env_path("ZGIT_UPDATE_INSTALL_DIR") {
        return if dir.is_absolute() { Ok(dir) } else { Err(format!("not absolute: {dir:?}")) };
    }
    let exe = env::current_exe()
        .and_then(fs::canonicalize)
        .map(strip_win_verbatim)
        .map_err(|e| e.to_string())?;
    if !force && is_package_managed_binary(&exe) {
        let hint = "was installed by a package manager; update through it, or pass --force";
        return Err(format!("{} {hint}", exe.display()));
    }
    exe.parent().map(Path::to_path_buf).ok_or("zgit has no parent folder".into())
}

fn perform_update(check_only: bool, force: bool) -> Result<String, String> {
    let root = cache_root_dir().ok_or("cannot resolve a private cache directory")?;
    let _ = crate::tools::sweep_stale_update_dirs(&root);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let staging = Staging(root.join(format!("update-tmp.{}.{nonce:x}", std::process::id())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0)
        .map_err(|e| format!("cannot stage in {}: {e}", root.display()))?;
    let tag = latest_release_tag(&staging.0)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    let newer = parse_semver(ver) > parse_semver(VERSION);
    let _ = touch_stamp(&root);
    if !newer && (check_only || !force) {
        return Ok(format!("zgit {VERSION} is up to date (latest release: {ver})"));
    }
    if check_only {
        return Ok(format!("Update available: zgit {VERSION} -> {ver} (run `zgit --update`)"));
    }

    let dir = install_dir(force)?;
    let base = env::var("ZGIT_UPDATE_BASE_URL")
        .unwrap_or_else(|_| format!("{REPO_URL}/releases/download/{tag}"));
    let sums_file = staging.0.join("SHA256SUMS");
    download(&format!("{base}/SHA256SUMS"), &sums_file)?;
    let sums = fs::read_to_string(&sums_file).map_err(|e| format!("bad SHA256SUMS: {e}"))?;
    let (mut targets, mut reasons) = (release_targets()?.into_iter(), Vec::new());
    let new_bin = loop {
        let Some(target) = targets.next() else { return Err(reasons.join("; ")) };
        match stage_target((&base, ver, target), &sums, &staging.0)? {
            Ok(bin) => break bin,
            Err(why) => reasons.push(why),
        }
    };

    sweep_retired_binaries(&dir);
    let [zgit, git] = ["zgit", "git"].map(|n| format!("{n}{EXE}"));
    // Replace any copied/hardlinked `git` shim BEFORE `zgit` so a partial failure never marks
    // `zgit` up-to-date while leaving `git` on the older version.
    let shim = dir.join(&git);
    let copied_shim = fs::symlink_metadata(&shim).is_ok_and(|m| m.is_file())
        && crate::wrapper::is_zgit_shim_binary(&shim);
    if copied_shim {
        replace_binary(&new_bin, &dir, &git)?;
    }
    replace_binary(&new_bin, &dir, &zgit)?;
    let also = if copied_shim { format!(" and {git}") } else { String::new() };
    Ok(format!("Updated zgit {VERSION} -> {ver} in {dir:?} ({zgit}{also}, SHA-256 verified)"))
}

/// `zgit --update [--check] [--force] [--quiet-auto]`. Errors carry the process exit code.
pub(crate) fn run_update_cli(args: &[OsString]) -> Result<String, (i32, String)> {
    const FLAGS: [&str; 3] = ["--check", "--force", "--quiet-auto"];
    if !args.iter().all(|a| FLAGS.iter().any(|f| a == f)) {
        return Err((2, "usage: zgit --update [--check] [--force]".into()));
    }
    let [check, force, quiet] = FLAGS.map(|f| args.iter().any(|a| a == f));
    match perform_update(check, force) {
        _ if quiet => Ok(String::new()),
        res => res.map_err(|e| (1, format!("update failed: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_and_policy_primitives() {
        let sha = |b: &[u8]| crate::sys::sha256_hex(b).unwrap();
        assert_eq!(sha(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let million = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        assert_eq!(sha(&[b'a'; 1_000_000]), million);
        let order = ["0.1.5-rc.2", "0.1.5-rc.10", "0.1.5-rc.10.x", "v0.1.5", "0.1.10+b.1", "1.0.0"];
        assert!(order.windows(2).all(|w| parse_semver(w[0]) < parse_semver(w[1])));
        assert!(order.into_iter().all(is_valid_release_tag));
        let bad = ["", "v1.2", "1.2.3.4", "1.2.3-", "1.2.3+", "v1.0.0/../../x", "1..2", "1.2.x"];
        assert!(!bad.into_iter().any(is_valid_release_tag));

        let json = r#"{"body":"\"tag_name\":\"v9.9.9\"","tag_name" : "v0.2.0"}"#;
        assert_eq!(extract_json_tag_name(json), Some("v0.2.0"));
        assert_eq!(extract_tag_from_url("https://x/y/releases/tag/v0.2.0?a#b"), Some("v0.2.0"));
        assert!(is_safe_archive_entry("zengit-0.2.0-x86_64-unknown-linux-gnu/zgit"));
        let bad = ["/etc/passwd", "a/../../b", " ../x", "C:\\x", "..", ""];
        assert!(!bad.into_iter().any(is_safe_archive_entry));
        assert!(is_package_managed_binary(Path::new(r"C:\ProgramData\chocolatey\bin\zgit.exe")));
        assert!(!is_package_managed_binary(Path::new("/home/alice/.local/bin/zgit")));
        assert!(is_build_artifact(Path::new("/w/target/x86_64-unknown-linux-musl/release/zgit")));
    }
}
