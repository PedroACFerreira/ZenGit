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

/// Strips Windows `\\?\` / `\\?\UNC\` verbatim prefixes up to `max_units` UTF-16 code units.
#[cfg(windows)]
fn strip_win_verbatim_limit(p: &Path, max_units: usize) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const UNC_LO: [u16; 4] = [b'u' as u16, b'n' as u16, b'c' as u16, b'\\' as u16];
    const UNC_HI: [u16; 4] = [b'U' as u16, b'N' as u16, b'C' as u16, b'\\' as u16];
    let wide: Vec<u16> = p.as_os_str().encode_wide().collect();
    if !wide.starts_with(&VERBATIM) {
        return None;
    }
    let rest = &wide[4..];
    if rest.len() >= 4
        && rest[..4].iter().zip(&UNC_LO).zip(&UNC_HI).all(|((&w, &lo), &hi)| w == lo || w == hi)
    {
        let tail = &rest[4..];
        if 2 + tail.len() < max_units {
            let mut out = Vec::with_capacity(2 + tail.len());
            out.push(b'\\' as u16);
            out.push(b'\\' as u16);
            out.extend_from_slice(tail);
            return Some(PathBuf::from(std::ffi::OsString::from_wide(&out)));
        }
        return None;
    }
    if rest.len() >= 3
        && ((rest[0] >= b'A' as u16 && rest[0] <= b'Z' as u16)
            || (rest[0] >= b'a' as u16 && rest[0] <= b'z' as u16))
        && rest[1] == b':' as u16
        && rest[2] == b'\\' as u16
        && rest.len() < max_units
    {
        return Some(PathBuf::from(std::ffi::OsString::from_wide(rest)));
    }
    None
}

/// Strips Windows `\\?\` / `\\?\UNC\` verbatim prefixes returned by `fs::canonicalize` whenever
/// the resulting UTF-16 path fits under `MAX_PATH - 12` (`248` code units).
#[cfg(windows)]
pub(crate) fn strip_win_verbatim(p: PathBuf) -> PathBuf {
    strip_win_verbatim_limit(&p, 248).unwrap_or(p)
}

#[cfg(not(windows))]
#[inline]
pub(crate) fn strip_win_verbatim(p: PathBuf) -> PathBuf {
    p
}

#[cfg(windows)]
#[inline]
fn win_norm_cmp_path(p: &Path) -> std::borrow::Cow<'_, Path> {
    match strip_win_verbatim_limit(p, usize::MAX) {
        Some(s) => std::borrow::Cow::Owned(s),
        None => std::borrow::Cow::Borrowed(p),
    }
}

#[inline]
pub(crate) fn path_eq(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        let (aa, ba) = (win_norm_cmp_path(a), win_norm_cmp_path(b));
        aa.as_ref() == ba.as_ref()
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

#[inline]
pub(crate) fn path_starts_with(path: &Path, base: &Path) -> bool {
    #[cfg(windows)]
    {
        let (pa, ba) = (win_norm_cmp_path(path), win_norm_cmp_path(base));
        pa.as_ref().starts_with(ba.as_ref())
    }
    #[cfg(not(windows))]
    {
        path.starts_with(base)
    }
}

#[inline]
pub(crate) fn path_strip_prefix(path: &Path, base: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let (pa, ba) = (win_norm_cmp_path(path), win_norm_cmp_path(base));
        pa.as_ref().strip_prefix(ba.as_ref()).ok().map(Path::to_path_buf)
    }
    #[cfg(not(windows))]
    {
        path.strip_prefix(base).ok().map(Path::to_path_buf)
    }
}

#[inline]
pub(crate) fn is_clean_tilde_rel_path(rel: &Path) -> bool {
    !rel.is_absolute()
        && !rel.has_root()
        && !matches!(rel.components().next(), Some(std::path::Component::Prefix(_)))
}

pub(crate) fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = open_nonblocking_ro(p).and_then(|f| f.metadata()) else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        meta.is_file()
            && (meta.mode() & 0o111) != 0
            && std::ffi::CString::new(p.as_os_str().as_bytes())
                .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 })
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
    #[cfg(not(windows))]
    {
        fs::rename(staged, target)
    }
    #[cfg(windows)]
    {
        let is_win_busy = |e: &io::Error| {
            e.kind() == ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5 | 32))
        };
        let mut last_err = match fs::rename(staged, target) {
            Ok(()) => return Ok(()),
            Err(e) if is_win_busy(&e) => e,
            Err(e) => return Err(e),
        };
        for delay_ms in [1u64, 3, 7] {
            std::thread::sleep(Duration::from_millis(delay_ms));
            match fs::rename(staged, target) {
                Ok(()) => return Ok(()),
                Err(e) if is_win_busy(&e) => last_err = e,
                Err(e) => return Err(e),
            }
        }
        if !target.exists() {
            return Err(last_err);
        }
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
                if !target.exists() {
                    let _ = fs::rename(&retired, target);
                }
                Err(re)
            }
        }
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

/// Marks descriptors `>= first_fd` close-on-exec, so detached background children never hold a
/// caller's pipes open while preserving Rust's internal exec-error pipe across `pre_exec`.
/// Async-signal-safe.
#[cfg(unix)]
pub(crate) unsafe fn close_extra_fds_from(first_fd: libc::c_int) {
    unsafe {
        #[cfg(target_os = "linux")]
        if libc::syscall(
            libc::SYS_close_range,
            first_fd.max(0) as libc::c_uint,
            u32::MAX as libc::c_uint,
            libc::CLOSE_RANGE_CLOEXEC,
        ) == 0
        {
            return;
        }
        #[cfg(target_os = "freebsd")]
        if libc::close_range(
            first_fd.max(0) as libc::c_uint,
            u32::MAX as libc::c_uint,
            libc::CLOSE_RANGE_CLOEXEC as libc::c_int,
        ) == 0
        {
            return;
        }
        let mut rl = libc::rlimit { rlim_cur: 1024, rlim_max: 1024 };
        let known = libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0;
        let upper = if known { rl.rlim_cur.min(65_536) as libc::c_int } else { 1024 };
        for fd in first_fd.max(0)..upper {
            let fl = libc::fcntl(fd, libc::F_GETFD);
            if fl >= 0 && (fl & libc::FD_CLOEXEC) == 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
            }
        }
    }
}

pub(crate) fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|s| !s.is_empty()).map(PathBuf::from)
}

#[cfg(any(windows, test))]
fn path_components_eq_ci(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    let (aa, ba) = (win_norm_cmp_path(a), win_norm_cmp_path(b));
    #[cfg(not(windows))]
    let (aa, ba) = (std::borrow::Cow::Borrowed(a), std::borrow::Cow::Borrowed(b));
    let mut ca = aa.components();
    let mut cb = ba.components();
    loop {
        match (ca.next(), cb.next()) {
            (None, None) => return true,
            (Some(std::path::Component::Normal(x)), Some(std::path::Component::Normal(y)))
                if x.eq_ignore_ascii_case(y) => {}
            (Some(x), Some(y)) if x == y => {}
            _ => return false,
        }
    }
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    if let Some(h) = env_path("HOME").filter(|p| p.is_absolute()) {
        return Some(h);
    }
    #[cfg(windows)]
    {
        if let Some(mut hd) = env::var_os("HOMEDRIVE").filter(|s| !s.is_empty())
            && let Some(hp) = env::var_os("HOMEPATH").filter(|s| !s.is_empty())
        {
            hd.push(&hp);
            let p = PathBuf::from(hd);
            if p.is_absolute() && p.is_dir() {
                let p_canon = fs::canonicalize(&p).ok();
                let is_sys32 = ["SYSTEMROOT", "WINDIR"].into_iter().any(|k| {
                    env_path(k).is_some_and(|r| {
                        let s32 = r.join("System32");
                        path_components_eq_ci(&p, &s32)
                            || (p_canon.is_some() && p_canon == fs::canonicalize(&s32).ok())
                    })
                });
                if !is_sys32 {
                    return Some(p);
                }
            }
        }
        env_path("USERPROFILE").filter(|p| p.is_absolute())
    }
    #[cfg(not(windows))]
    {
        None
    }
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
        b".budget.lock",
        b"singleflight",
        b"quiet-setups",
        b"rename-warns",
        b"stock-git-bins",
        b"stats.bin",
        b"autoupdate",
        b"autoupdate.stamp",
        b"autoupdate.lock",
    ];
    const SUFFIXES: &[&[u8]] =
        &[b".zgidx", b".zgmeta", b".zgfp", b".zgidx.autowarm", b".zgwalk", b".flight", b".lock"];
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
            || nb.starts_with(b"update-tmp.")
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
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.file_type().is_symlink() || m.uid() != euid() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted private directory"));
        }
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
            cache_file.with_extension("zgfp"),
            cache_file.with_extension("zgidx.lock"),
            cache_file.with_extension("zgidx.autowarm"),
        ];
        if let Some(dir) = cache_file.parent() {
            heal_dir_0700(dir, 0o077, 0);
            const NAMES: [&str; 5] =
                ["quiet-setups", "rename-warns", "stock-git-bins", "stats.bin", "autoupdate.stamp"];
            files.extend(NAMES.map(|name| dir.join(name)));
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

/// `None` when `path` has no readable modification time. A clock slightly behind counts as recent.
pub(crate) fn modified_within(path: &Path, window: Duration) -> Option<bool> {
    let t = fs::metadata(path).and_then(|m| m.modified()).ok()?;
    Some(t.elapsed().unwrap_or_else(|e| e.duration()) < window)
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

pub(crate) fn is_safe_cache_path(p: &Path) -> bool {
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

/// Outcome of one non-blocking advisory lock attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockTry {
    Acquired,
    /// Another holder has the lock, so waiting can succeed.
    Contended,
    /// The filesystem or OS cannot lock this file, so waiting never succeeds.
    Unsupported,
}

fn lock_try(res: Result<(), fs::TryLockError>) -> LockTry {
    match res {
        Ok(()) => LockTry::Acquired,
        // `std` maps `EWOULDBLOCK` and Windows `ERROR_LOCK_VIOLATION` (33) here.
        Err(fs::TryLockError::WouldBlock) => LockTry::Contended,
        Err(fs::TryLockError::Error(e)) if e.kind() == ErrorKind::Interrupted => LockTry::Contended,
        Err(fs::TryLockError::Error(_)) => LockTry::Unsupported,
    }
}

pub fn try_lock_exclusive_status(f: &File) -> LockTry {
    lock_try(f.try_lock())
}

pub fn try_lock_shared_status(f: &File) -> LockTry {
    lock_try(f.try_lock_shared())
}

/// Acquires an advisory exclusive lock on `file` with bounded wait and PID-jittered backoff.
/// Returns `false` without waiting when the filesystem cannot lock.
pub(crate) fn try_lock_bounded(file: &File, timeout: Duration) -> bool {
    match try_lock_exclusive_status(file) {
        LockTry::Acquired => return true,
        LockTry::Unsupported => return false,
        LockTry::Contended => {}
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

/// `available_parallelism`, asked once per process: each query re-reads affinity and cgroup quotas.
pub(crate) fn cached_parallelism() -> Option<usize> {
    static CPUS: OnceLock<Option<usize>> = OnceLock::new();
    *CPUS.get_or_init(|| std::thread::available_parallelism().ok().map(|n| n.get()))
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
    let pool_n = cached_parallelism().unwrap_or(4).clamp(4, 32);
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
        match try_lock_exclusive_status(&file) {
            LockTry::Acquired => held.push(file),
            // Lockless filesystem: tokens cannot be leased, so grant the full request.
            LockTry::Unsupported if held.is_empty() => return (desired_max, Vec::new()),
            LockTry::Contended | LockTry::Unsupported => {}
        }
    }
    (1 + held.len(), held)
}

/// Spawns `cmd` on Windows with `HANDLE_FLAG_INHERIT` temporarily cleared on the three standard
/// handles so a detached background child never holds a caller's captured stdout/stderr pipe open.
#[cfg(windows)]
pub(crate) fn spawn_without_std_handle_inherit(cmd: &mut std::process::Command) {
    const STD_IDS: [u32; 3] = [(-10i32) as u32, (-11i32) as u32, (-12i32) as u32];
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    unsafe extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> isize;
        fn GetHandleInformation(hObject: isize, lpdwFlags: *mut u32) -> i32;
        fn SetHandleInformation(hObject: isize, dwMask: u32, dwFlags: u32) -> i32;
    }
    let mut saved = [(0isize, false); 3];
    for (slot, id) in saved.iter_mut().zip(STD_IDS) {
        let h = unsafe { GetStdHandle(id) };
        if h != 0 && h != -1 {
            let mut flags = 0u32;
            if unsafe { GetHandleInformation(h, &mut flags) } != 0
                && (flags & HANDLE_FLAG_INHERIT) != 0
                && unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } != 0
            {
                *slot = (h, true);
            }
        }
    }
    let _ = cmd.spawn();
    for (h, restore) in saved {
        if restore {
            unsafe {
                let _ = SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            }
        }
    }
}

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (slot, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let (x, y) = (w[i - 15], w[i - 2]);
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, wi) in SHA256_K.iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(*k).wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
    }
    for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *st = st.wrapping_add(add);
    }
}

/// Lowercase hex SHA-256 (FIPS 180-4) of everything `src` yields.
pub(crate) fn sha256_hex(mut src: impl Read) -> io::Result<String> {
    const CHUNK: usize = 64 * 1024;
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (mut buf, mut total) = (Vec::with_capacity(CHUNK + 72), 0u64);
    loop {
        buf.clear();
        src.by_ref().take(CHUNK as u64).read_to_end(&mut buf)?;
        total += buf.len() as u64;
        let last = buf.len() < CHUNK;
        if last {
            buf.push(0x80);
            while buf.len() % 64 != 56 {
                buf.push(0);
            }
            buf.extend_from_slice(&(total * 8).to_be_bytes());
        }
        for block in buf.as_chunks::<64>().0 {
            sha256_compress(&mut state, block);
        }
        if last {
            return Ok(state.map(|word| format!("{word:08x}")).concat());
        }
    }
}

pub(crate) fn sha256_file_hex(path: &Path) -> io::Result<String> {
    sha256_hex(File::open(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_rel_path_guard_rejects_roots_and_win_prefixes() {
        assert!(is_clean_tilde_rel_path(Path::new("sub/gitconfig")));
        assert!(!is_clean_tilde_rel_path(Path::new("/etc/gitconfig")));
        assert!(path_components_eq_ci(
            Path::new("/Windows/system32"),
            Path::new("/WINDOWS/System32/"),
        ));
        assert!(!path_components_eq_ci(
            Path::new("/Windows/system32/drivers"),
            Path::new("/WINDOWS/System32"),
        ));
        #[cfg(windows)]
        {
            assert!(!is_clean_tilde_rel_path(Path::new("C:foo")));
            assert!(!is_clean_tilde_rel_path(Path::new(r"C:\foo")));
            assert!(!is_clean_tilde_rel_path(Path::new(r"\foo")));
            assert!(path_components_eq_ci(
                Path::new(r"c:\Windows\system32"),
                Path::new(r"\\?\C:\WINDOWS\System32\"),
            ));
            let short = Path::new(r"C:\root\repo\sub");
            let long_seg = "a".repeat(250);
            let deep = PathBuf::from(format!(r"\\?\C:\root\repo\sub\{long_seg}"));
            assert!(path_starts_with(&deep, short));
            assert!(!path_eq(&deep, short));
            assert_eq!(path_strip_prefix(&deep, short), Some(PathBuf::from(&long_seg)));
            let unc_short = Path::new(r"\\server\share\repo");
            let unc_deep = PathBuf::from(format!(r"\\?\UNC\server\share\repo\{long_seg}"));
            assert!(path_starts_with(&unc_deep, unc_short));
        }
    }
}
