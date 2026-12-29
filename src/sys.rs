//! Cross-platform OS primitives, private `0600`/`0700` cache file operations,
//! user directory resolution, and zero-cost endian byte readers.

use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);

// ── Endian byte readers (zero-cost slice helpers) ───────────────────────────

#[inline(always)]
pub(crate) fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline(always)]
pub(crate) fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
pub(crate) fn le_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
pub(crate) fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline(always)]
pub(crate) fn be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline(always)]
pub(crate) fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

// ── Identity, privilege, & fast byte/path helpers ───────────────────────────

#[cfg(unix)]
#[inline]
pub(crate) fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// True when running setuid, setgid, or `AT_SECURE` (untrusted caller environment).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline]
pub(crate) fn is_elevated_setid() -> bool {
    unsafe {
        libc::getauxval(libc::AT_SECURE) != 0
            || libc::getuid() != libc::geteuid()
            || libc::getgid() != libc::getegid()
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
#[inline]
pub(crate) fn is_elevated_setid() -> bool {
    unsafe { libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid() }
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn is_elevated_setid() -> bool {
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
    {
        false
    }
}

/// Fast `memchr`-accelerated byte subslice search.
pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len() + 1;
    let mut off = 0usize;
    while off < limit {
        #[cfg(unix)]
        let rel = unsafe {
            let found = libc::memchr(
                haystack.as_ptr().add(off) as *const libc::c_void,
                i32::from(first),
                limit - off,
            );
            if found.is_null() {
                None
            } else {
                Some((found as usize) - (haystack.as_ptr().add(off) as usize))
            }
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
    {
        std::str::from_utf8(raw).ok().map(PathBuf::from)
    }
}

pub(crate) fn is_executable_file(p: &Path) -> bool {
    let Ok(f) = open_nonblocking_ro(p) else {
        return false;
    };
    let Ok(meta) = f.metadata() else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.is_file() && (meta.mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

// ── Non-blocking & private `0600` / `0700` file operations ──────────────────

pub(crate) fn open_nonblocking_ro(p: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    opts.open(p)
}

pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = open_nonblocking_ro(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "non-regular or oversize",
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversize",
        ));
    }
    Ok(buf)
}

pub(crate) fn open_private_rw(path: &Path, truncate: bool) -> std::io::Result<File> {
    crate::guard::ignore_file_size_signal();
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != euid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "untrusted cache file",
            ));
        }
        if (m.permissions().mode() & 0o777) != 0o600 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "non-regular cache file",
        ));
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
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
pub(crate) fn open_private_temp(target: &Path, tag: &str) -> std::io::Result<(File, PathBuf)> {
    crate::guard::ignore_file_size_signal();
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = target.with_extension(format!("{tag}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted temp slots",
    ))
}

/// Atomically replaces `target` with `staged`, falling back on Windows to a rename-aside
/// (`<target>.retire.<pid>.<seq>`) when active `Mmap` readers or running `.exe` handles
/// block direct `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` with `ERROR_ACCESS_DENIED`.
pub(crate) fn atomic_replace_file(staged: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && target.exists() => {
            let pid = std::process::id();
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let retired = target.with_extension(format!("retire.{pid}.{seq}"));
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
) -> std::io::Result<()> {
    let (mut f, tmp) = open_private_temp(target, tag)?;
    let write_res = f.write_all(payload).and_then(|()| {
        if sync_bg {
            sync_if_background(&f)
        } else {
            Ok(())
        }
    });
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_replace_file(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[inline]
pub(crate) fn sync_if_background(file: &File) -> std::io::Result<()> {
    if env::var_os("ZGIT_AUTOWARM_CHILD").is_some() {
        file.sync_data()
    } else {
        Ok(())
    }
}

#[inline]
pub(crate) fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut rem, mut cur_off) = (buf, offset);
        while !rem.is_empty() {
            match file.seek_read(rem, cur_off) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ));
                }
                Ok(n) => {
                    rem = &mut rem[n..];
                    cur_off = cur_off.saturating_add(n as u64);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported platform",
        ))
    }
}

#[inline]
pub(crate) fn write_all_at_file(file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut rem, mut cur_off) = (buf, offset);
        while !rem.is_empty() {
            match file.seek_write(rem, cur_off) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => {
                    rem = &rem[n..];
                    cur_off = cur_off.saturating_add(n as u64);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported platform",
        ))
    }
}

// ── User home, cache root, & permission healing ─────────────────────────────

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

#[cfg(unix)]
fn is_protected_non_cache_dir(dir: &Path) -> bool {
    if dir.parent().is_none()
        || matches!(
            dir.to_str(),
            Some("/var" | "/usr" | "/etc" | "/opt" | "/home" | "/Users")
        )
    {
        return true;
    }
    user_home_dir().is_some_and(|h| h == dir)
}

#[cfg(unix)]
pub(crate) fn is_dedicated_zgit_cache_dir(dir: &Path, m: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if is_protected_non_cache_dir(dir) || (m.permissions().mode() & 0o7000) != 0 {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd {
        let Ok(e) = ent else { return false };
        let name = e.file_name();
        let nb = name.as_encoded_bytes();
        let known = nb == b"zgit.key"
            || nb == b"zgit.key.lock"
            || nb == b".maint.lock"
            || nb == b"singleflight"
            || nb == b"quiet-setups"
            || nb == b"rename-warns"
            || nb == b"stock-git-bins"
            || nb == b"stats.bin"
            || nb.ends_with(b".zgidx")
            || nb.ends_with(b".zgmeta")
            || nb.ends_with(b".zgidx.lock")
            || nb.ends_with(b".zgidx.autowarm")
            || nb.ends_with(b".zgwalk")
            || nb.ends_with(b".flight")
            || nb.ends_with(b".lock")
            || contains_subslice(nb, b".tmp.")
            || contains_subslice(nb, b".retire.");
        if !known {
            return false;
        }
    }
    true
}

pub(crate) fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if let Ok(m) = fs::symlink_metadata(dir)
            && m.file_type().is_dir()
            && m.uid() == euid()
            && (m.permissions().mode() & 0o777) != 0o700
            && is_dedicated_zgit_cache_dir(dir, &m)
        {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

pub(crate) fn heal_cache_permissions(cache_file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let cur_euid = euid();
        if let Some(dir) = cache_file.parent()
            && let Ok(m) = fs::symlink_metadata(dir)
            && m.file_type().is_dir()
            && m.uid() == cur_euid
            && (m.permissions().mode() & 0o077) != 0
            && is_dedicated_zgit_cache_dir(dir, &m)
        {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let mut files = vec![
            cache_file.to_path_buf(),
            cache_file.with_extension("zgmeta"),
            cache_file.with_extension("zgidx.lock"),
            cache_file.with_extension("zgidx.autowarm"),
        ];
        if let Some(dir) = cache_file.parent() {
            files.push(dir.join("quiet-setups"));
            files.push(dir.join("rename-warns"));
            files.push(dir.join("stock-git-bins"));
            files.push(dir.join("stats.bin"));
        }
        for p in files {
            if let Ok(m) = fs::symlink_metadata(&p)
                && m.file_type().is_file()
                && m.uid() == cur_euid
                && (m.permissions().mode() & 0o077) != 0
            {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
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
    let Ok(meta) = fs::symlink_metadata(wp) else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            heal_cache_permissions(wp);
        }
    }
    if let Ok(mtime) = meta.modified()
        && SystemTime::now().duration_since(mtime).unwrap_or_default()
            >= Duration::from_secs(24 * 3600)
    {
        let _ = touch_cache_daily(wp);
    }
}

pub(crate) fn is_ramdisk_prefix(p: &Path) -> bool {
    p.starts_with("/tmp")
        || p.starts_with("/private/tmp")
        || p.starts_with("/var/tmp")
        || p.starts_with("/private/var/tmp")
        || p.starts_with("/dev/shm")
        || p.starts_with("/run/shm")
}

pub(crate) fn is_removable_mount_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.starts_with("/run/media/")
        || s.starts_with("/media/")
        || s.starts_with("/mnt/")
        || s.starts_with("/Volumes/")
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
            use std::os::unix::fs::MetadataExt;
            let cur_euid = euid();
            let mut cur = p.to_path_buf();
            for depth in 0..3 {
                if let Ok(dm) = fs::symlink_metadata(&cur) {
                    if dm.file_type().is_symlink() {
                        // Never follow symlinks on `zgit` / `v1` leaf dirs (`depth < 2`), while
                        // allowing a user's own `~/.cache` symlink (`depth == 2`) to fast NVMe storage.
                        if depth < 2 || dm.uid() != cur_euid {
                            return None;
                        }
                        let Ok(tm) = fs::metadata(&cur) else {
                            return None;
                        };
                        if !tm.is_dir() || tm.uid() != cur_euid {
                            return None;
                        }
                        if fs::canonicalize(&cur).is_ok_and(|c| is_ramdisk_prefix(&c)) {
                            return None;
                        }
                        break;
                    }
                    if !dm.file_type().is_dir() || dm.uid() != cur_euid {
                        return None;
                    }
                    break;
                }
                if !cur.pop() {
                    break;
                }
            }
            Some(p.to_path_buf())
        };
        #[cfg(not(unix))]
        let check_dir_owner = |p: &Path| -> Option<PathBuf> { Some(p.to_path_buf()) };

        if let Some(custom) = env::var_os("ZGIT_CACHE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| is_safe_cache_path(p))
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let cur_euid = euid();
                if let Ok(dm) = fs::symlink_metadata(&custom) {
                    if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
                        return None;
                    }
                    if dm.uid() != cur_euid {
                        let sub = custom.join(format!("uid-{cur_euid}"));
                        if let Ok(sm) = fs::symlink_metadata(&sub)
                            && (sm.file_type().is_symlink()
                                || !sm.file_type().is_dir()
                                || sm.uid() != cur_euid)
                        {
                            return None;
                        }
                        return Some(sub);
                    }
                }
            }
            return Some(custom);
        }
        if let Some(xdg) = env::var_os("XDG_CACHE_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| is_safe_cache_path(p))
        {
            return check_dir_owner(&xdg.join("zgit/v1"));
        }
        #[cfg(windows)]
        if let Some(la) = env::var_os("LOCALAPPDATA")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            return Some(la.join("zgit/v1"));
        }
        let home = user_home_dir().filter(|p| is_safe_cache_path(p))?;
        check_dir_owner(&home.join(".cache/zgit/v1"))
    })
    .clone()
}
