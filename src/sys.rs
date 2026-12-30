//! Cross-platform OS primitives, private `0600`/`0700` cache file operations,
//! user directory resolution, and zero-cost endian byte readers.

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);

macro_rules! int_at {
    ($name:ident, $ty:ty, $conv:ident, $n:literal) => {
        #[inline(always)]
        pub(crate) fn $name(b: &[u8], off: usize) -> $ty {
            <$ty>::$conv(b[off..off + $n].try_into().unwrap())
        }
    };
}
int_at!(le_u16, u16, from_le_bytes, 2);
int_at!(le_u32, u32, from_le_bytes, 4);
int_at!(le_i32, i32, from_le_bytes, 4);
int_at!(le_u64, u64, from_le_bytes, 8);
int_at!(be_u16, u16, from_be_bytes, 2);
int_at!(be_u32, u32, from_be_bytes, 4);

#[cfg(unix)]
#[inline]
pub(crate) fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// True when running setuid, setgid, or `AT_SECURE` (untrusted caller environment).
#[inline]
pub(crate) fn is_elevated_setid() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        libc::getauxval(libc::AT_SECURE) != 0
            || libc::getuid() != libc::geteuid()
            || libc::getgid() != libc::getegid()
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    unsafe {
        libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid()
    }
    #[cfg(not(unix))]
    false
}

/// True when setuid/setgid/`AT_SECURE` OR running as `euid == 0` (`root`).
#[inline]
pub(crate) fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        is_elevated_setid() || euid() == 0
    }
    #[cfg(not(unix))]
    false
}

/// Fast `memchr`-accelerated byte subslice search.
pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let (first, limit, mut off) = (needle[0], haystack.len() - needle.len() + 1, 0usize);
    while off < limit {
        #[cfg(unix)]
        let rel = unsafe {
            let base = haystack.as_ptr().add(off);
            let found = libc::memchr(base as *const libc::c_void, i32::from(first), limit - off);
            (!found.is_null()).then(|| (found as usize) - (base as usize))
        };
        #[cfg(not(unix))]
        let rel = haystack[off..limit].iter().position(|&b| b == first);
        let Some(r) = rel else { return false };
        let idx = off + r;
        if &haystack[idx..idx + needle.len()] == needle {
            return true;
        }
        off = idx + 1;
    }
    false
}

pub(crate) fn path_from_os_bytes(raw: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(raw)))
    }
    #[cfg(not(unix))]
    std::str::from_utf8(raw).ok().map(PathBuf::from)
}

pub(crate) fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = open_nonblocking_ro(p).and_then(|f| f.metadata()) else { return false };
    #[cfg(unix)]
    {
        meta.is_file() && (meta.mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

pub(crate) fn open_nonblocking_ro(p: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    opts.open(p)
}

pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = open_nonblocking_ro(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return Err(io::Error::new(ErrorKind::InvalidData, "non-regular or oversize"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    (buf.len() <= max_bytes)
        .then_some(buf)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "oversize"))
}

pub(crate) fn open_private_rw(path: &Path, truncate: bool) -> io::Result<File> {
    crate::guard::ignore_file_size_signal();
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != euid() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted cache file"));
        }
        if (m.permissions().mode() & 0o777) != 0o600 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "non-regular cache file"));
    }
    if truncate {
        f.set_len(0)?;
    }
    Ok(f)
}

pub(crate) fn open_private_ro(path: &Path) -> Option<File> {
    open_private_ro_meta(path).map(|(f, _)| f)
}

pub(crate) fn open_private_ro_meta(path: &Path) -> Option<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file())?;
    #[cfg(unix)]
    {
        if m.uid() != euid() {
            return None;
        }
        if (m.permissions().mode() & 0o077) != 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Some((f, m))
}

/// Atomically creates a brand-new `0600` temp file (`O_CREAT | O_EXCL`, never following symlinks).
pub(crate) fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    crate::guard::ignore_file_size_signal();
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = target.with_extension(format!("{tag}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted temp slots"))
}

/// Atomically replaces `target` with `staged`, falling back on Windows to a `.retire.` rename-aside.
pub(crate) fn atomic_replace_file(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == ErrorKind::PermissionDenied && target.exists() => {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let retired = target.with_extension(format!("retire.{}.{seq}", std::process::id()));
            let _ = fs::remove_file(&retired);
            fs::rename(target, &retired)?;
            match fs::rename(staged, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&retired);
                    Ok(())
                }
                Err(re) => {
                    let _ = fs::rename(&retired, target);
                    Err(re)
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// Crash-atomically writes `payload` into a `0600` sibling temp file and renames it onto `target`.
pub(crate) fn atomic_write_private(
    target: &Path,
    tag: &str,
    payload: &[u8],
    sync_bg: bool,
) -> io::Result<()> {
    let (mut f, tmp) = open_private_temp(target, tag)?;
    let res =
        f.write_all(payload).and_then(|()| if sync_bg { sync_if_background(&f) } else { Ok(()) });
    drop(f);
    let res = res.and_then(|()| atomic_replace_file(&tmp, target));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[inline]
pub(crate) fn sync_if_background(file: &File) -> io::Result<()> {
    if env::var_os("ZGIT_AUTOWARM_CHILD").is_some() { file.sync_data() } else { Ok(()) }
}

#[inline]
pub(crate) fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_exact_at(file, buf, offset);
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut rem, mut cur_off) = (buf, offset);
        while !rem.is_empty() {
            match file.seek_read(rem, cur_off) {
                Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "short read")),
                Ok(n) => (rem, cur_off) = (&mut rem[n..], cur_off.saturating_add(n as u64)),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(io::Error::new(ErrorKind::Unsupported, "unsupported platform"))
    }
}

#[inline]
pub(crate) fn write_all_at_file(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::write_all_at(file, buf, offset);
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut rem, mut cur_off) = (buf, offset);
        while !rem.is_empty() {
            match file.seek_write(rem, cur_off) {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "short write")),
                Ok(n) => (rem, cur_off) = (&rem[n..], cur_off.saturating_add(n as u64)),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(io::Error::new(ErrorKind::Unsupported, "unsupported platform"))
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE")).filter(|p| p.is_absolute())
}

#[cfg(unix)]
fn is_protected_non_cache_dir(dir: &Path) -> bool {
    dir.parent().is_none()
        || matches!(dir.to_str(), Some("/var" | "/usr" | "/etc" | "/opt" | "/home" | "/Users"))
        || user_home_dir().is_some_and(|h| h == dir)
}

#[cfg(unix)]
pub(crate) fn is_dedicated_zgit_cache_dir(dir: &Path, m: &fs::Metadata) -> bool {
    const EXACT: &[&[u8]] = &[
        b"zgit.key",
        b"zgit.key.lock",
        b".maint.lock",
        b"singleflight",
        b"quiet-setups",
        b"rename-warns",
        b"stock-git-bins",
        b"stats.bin",
    ];
    const SUFFIXES: &[&[u8]] =
        &[b".zgidx", b".zgmeta", b".zgidx.autowarm", b".zgwalk", b".flight", b".lock"];
    if is_protected_non_cache_dir(dir) || (m.permissions().mode() & 0o7000) != 0 {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else { return false };
    for ent in rd {
        let Ok(e) = ent else { return false };
        let name = e.file_name();
        let nb = name.as_encoded_bytes();
        if !(EXACT.contains(&nb)
            || SUFFIXES.iter().any(|s| nb.ends_with(s))
            || contains_subslice(nb, b".tmp.")
            || contains_subslice(nb, b".retire."))
        {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn heal_dir_0700(dir: &Path, mask: u32, want: u32) {
    use std::os::fd::AsRawFd as _;
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if let Ok(f) = opts.open(dir)
        && let Ok(m) = f.metadata()
        && m.file_type().is_dir()
        && m.uid() == euid()
        && (m.permissions().mode() & mask) != want
        && is_dedicated_zgit_cache_dir(dir, &m)
    {
        unsafe {
            let _ = libc::fchmod(f.as_raw_fd(), 0o700);
        }
    }
}

pub(crate) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        heal_dir_0700(dir, 0o777, 0o700);
        Ok(())
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
}

pub(crate) fn heal_cache_permissions(cache_file: &Path) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let mut files = vec![
            cache_file.to_path_buf(),
            cache_file.with_extension("zgmeta"),
            cache_file.with_extension("zgidx.lock"),
            cache_file.with_extension("zgidx.autowarm"),
        ];
        if let Some(dir) = cache_file.parent() {
            heal_dir_0700(dir, 0o077, 0);
            for name in ["quiet-setups", "rename-warns", "stock-git-bins", "stats.bin"] {
                files.push(dir.join(name));
            }
        }
        for p in files {
            if let Some((f, m)) = open_private_ro_meta(&p)
                && (m.permissions().mode() & 0o077) != 0
            {
                unsafe {
                    let _ = libc::fchmod(f.as_raw_fd(), 0o600);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = cache_file;
}

pub(crate) fn touch_cache_daily(path: &Path) -> bool {
    let now = SystemTime::now();
    open_private_rw(path, false).is_ok_and(|f| f.set_modified(now).is_ok())
}

pub(crate) fn maintain_walk_sidecar(wp: &Path) {
    let Ok(meta) = fs::symlink_metadata(wp) else { return };
    #[cfg(unix)]
    if (meta.permissions().mode() & 0o077) != 0 {
        heal_cache_permissions(wp);
    }
    if let Ok(mtime) = meta.modified()
        && SystemTime::now().duration_since(mtime).unwrap_or_default() >= Duration::from_secs(86400)
    {
        let _ = touch_cache_daily(wp);
    }
}

pub(crate) fn is_ramdisk_prefix(p: &Path) -> bool {
    ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm", "/run/shm"]
        .iter()
        .any(|x| p.starts_with(x))
}

pub(crate) fn is_removable_mount_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    ["/run/media/", "/media/", "/mnt/", "/Volumes/"].iter().any(|x| s.starts_with(x))
}

fn is_safe_cache_path(p: &Path) -> bool {
    if !p.is_absolute() || is_ramdisk_prefix(p) {
        return false;
    }
    let mut anc = p;
    while !anc.exists() {
        let Some(parent) = anc.parent() else { break };
        anc = parent;
    }
    !fs::canonicalize(anc).is_ok_and(|c| is_ramdisk_prefix(&c))
}

pub fn cache_root_dir() -> Option<PathBuf> {
    static ROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    ROOT.get_or_init(|| {
        if is_elevated_setid() {
            return None;
        }
        #[cfg(unix)]
        let check_dir_owner = |p: &Path| -> Option<PathBuf> {
            let (cur_euid, mut cur) = (euid(), p.to_path_buf());
            for depth in 0..3 {
                if let Ok(dm) = fs::symlink_metadata(&cur) {
                    if dm.file_type().is_symlink() {
                        let ok = depth >= 2
                            && dm.uid() == cur_euid
                            && fs::metadata(&cur)
                                .is_ok_and(|tm| tm.is_dir() && tm.uid() == cur_euid)
                            && !fs::canonicalize(&cur).is_ok_and(|c| is_ramdisk_prefix(&c));
                        return ok.then(|| p.to_path_buf());
                    }
                    return (dm.file_type().is_dir() && dm.uid() == cur_euid)
                        .then(|| p.to_path_buf());
                }
                if !cur.pop() {
                    break;
                }
            }
            Some(p.to_path_buf())
        };
        #[cfg(not(unix))]
        let check_dir_owner = |p: &Path| -> Option<PathBuf> { Some(p.to_path_buf()) };

        if let Some(custom) = env_path("ZGIT_CACHE_DIR").filter(|p| is_safe_cache_path(p)) {
            #[cfg(unix)]
            if let Ok(dm) = fs::symlink_metadata(&custom) {
                if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
                    return None;
                }
                let cur_euid = euid();
                if dm.uid() != cur_euid {
                    let sub = custom.join(format!("uid-{cur_euid}"));
                    if fs::symlink_metadata(&sub).is_ok_and(|sm| {
                        sm.file_type().is_symlink()
                            || !sm.file_type().is_dir()
                            || sm.uid() != cur_euid
                    }) {
                        return None;
                    }
                    return Some(sub);
                }
            }
            return Some(custom);
        }
        if let Some(xdg) = env_path("XDG_CACHE_HOME").filter(|p| is_safe_cache_path(p)) {
            return check_dir_owner(&xdg.join("zgit/v1"));
        }
        #[cfg(windows)]
        if let Some(la) = env_path("LOCALAPPDATA").filter(|p| p.is_absolute()) {
            return Some(la.join("zgit/v1"));
        }
        check_dir_owner(&user_home_dir().filter(|p| is_safe_cache_path(p))?.join(".cache/zgit/v1"))
    })
    .clone()
}

/// Acquires an advisory exclusive lock on `file` with bounded wait and PID-jittered backoff.
pub(crate) fn try_lock_bounded(file: &File, timeout: Duration) -> bool {
    if file.try_lock().is_ok() {
        return true;
    }
    let dl = Instant::now() + timeout;
    let jitter_ms = u64::from(std::process::id().wrapping_mul(0x9e37_79b9) & 3);
    let mut sleep_ms = 1u64 + jitter_ms;
    loop {
        let now = Instant::now();
        if now >= dl {
            return false;
        }
        std::thread::sleep(Duration::from_millis(sleep_ms).min(dl.saturating_duration_since(now)));
        if file.try_lock().is_ok() {
            return true;
        }
        sleep_ms = (sleep_ms * 2).min(10 + jitter_ms);
    }
}

/// Self-regulating cross-process worker budget for massive agent swarms.
/// Always grants `1` non-blocking baseline worker; extra workers `2..=desired_max` lease kernel
/// `flock`/`LockFileEx` tokens from `singleflight/wtoken_<NN>.lock` (auto-freed by OS on exit).
pub(crate) fn acquire_swarm_worker_budget(desired_max: usize) -> (usize, Vec<File>) {
    static SWARM_SEQ: AtomicU32 = AtomicU32::new(0);
    if desired_max <= 1 {
        return (1, Vec::new());
    }
    let Some(dir) = cache_root_dir().map(|d| d.join("singleflight")) else {
        return (desired_max.min(2), Vec::new());
    };
    let pool_n = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(4, 32);
    let want_extra = (desired_max - 1).min(pool_n.saturating_sub(1).max(1));
    let max_probes = pool_n.min(want_extra.saturating_mul(3).max(4));
    let seed = (std::process::id()
        ^ SWARM_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x85eb_ca6b))
    .wrapping_mul(0x9e37_79b9) as usize;

    let mut held = Vec::with_capacity(want_extra);
    let mut dir_created = false;
    for step in 0..max_probes {
        if held.len() >= want_extra {
            break;
        }
        let slot = (seed + step) % pool_n;
        let path = dir.join(format!("wtoken_{slot:02x}.lock"));
        let file = match open_private_rw(&path, false) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound && !dir_created => {
                dir_created = true;
                if create_private_dir_all(&dir).is_err() {
                    break;
                }
                match open_private_rw(&path, false) {
                    Ok(f) => f,
                    Err(_) => continue,
                }
            }
            Err(_) => continue,
        };
        #[cfg(windows)]
        if file.metadata().map_or(0, |m| m.len()) == 0 {
            let _ = file.set_len(1);
        }
        if file.try_lock().is_ok() {
            held.push(file);
        }
    }
    (1 + held.len(), held)
}
