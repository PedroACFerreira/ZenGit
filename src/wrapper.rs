//! Drop-in `git` wrapper loop prevention, ancestor process-chain inspection, and stock `git` resolution.

use std::{
    env,
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{
    auth::{cache_secret_for_file, keyed_fast_hash64},
    sys::{
        cache_root_dir, contains_subslice, open_private_ro, open_private_rw, read_exact_at_file,
        write_all_at_file,
    },
};

/// Embedded `.rodata` marker recognizing another `zgit` binary up to `16 MiB` (`black_box` in `main`).
#[used]
pub(crate) static ZGIT_SELF_MARKER: [u8; 16] = *b"ZGIT_SELF_9F4A2C";

pub(crate) fn tag_seen_bins(seen_bins: &[PathBuf]) -> Option<OsString> {
    let mut tagged = OsString::from(format!("{}=", std::process::id()));
    tagged.push(env::join_paths(seen_bins).ok()?);
    Some(tagged)
}

#[cfg(target_os = "linux")]
fn linux_parent_pid(pid: u32) -> Option<u32> {
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.get(stat.iter().rposition(|&b| b == b')')? + 2..)?;
    let ppid_b = after.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty()).nth(1)?;
    let ppid: u32 = std::str::from_utf8(ppid_b).ok()?.parse().ok()?;
    (ppid > 1).then_some(ppid)
}

#[cfg(target_os = "macos")]
fn sysctl_parent_and_exe(pid: u32) -> Option<(u32, Option<PathBuf>)> {
    use libc::{c_int, c_void};
    use std::os::unix::ffi::OsStringExt;
    #[repr(C)]
    #[derive(Default)]
    struct ProcBsdShortInfo {
        pbsi_pid: u32,
        pbsi_ppid: u32,
        pbsi_pgid: u32,
        pbsi_status: u32,
        pbsi_comm: [u8; 16],
        pbsi_flags: u32,
        pbsi_uid: u32,
        pbsi_gid: u32,
        pbsi_ruid: u32,
        pbsi_rgid: u32,
        pbsi_svuid: u32,
        pbsi_svgid: u32,
        pbsi_rfu: u32,
    }
    unsafe extern "C" {
        fn proc_pidinfo(p: c_int, flv: c_int, arg: u64, buf: *mut c_void, sz: c_int) -> c_int;
        fn proc_pidpath(p: c_int, buf: *mut c_void, sz: u32) -> c_int;
    }
    let mut bsi = ProcBsdShortInfo::default();
    let need = std::mem::size_of::<ProcBsdShortInfo>() as c_int;
    if unsafe { proc_pidinfo(pid as c_int, 13, 0, std::ptr::from_mut(&mut bsi).cast(), need) }
        < need
        || bsi.pbsi_ppid <= 1
    {
        return None;
    }
    let (ppid, mut path_buf) = (bsi.pbsi_ppid, [0u8; 4096]);
    let plen = unsafe { proc_pidpath(ppid as c_int, path_buf.as_mut_ptr().cast(), 4096) };
    let exe = (plen > 0 && (plen as usize) <= path_buf.len())
        .then(|| PathBuf::from(OsString::from_vec(path_buf[..plen as usize].to_vec())));
    Some((ppid, exe))
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "dragonfly"))]
fn bsd_sysctl(mib: &mut [libc::c_int]) -> Option<Vec<u8>> {
    let (n, null) = (mib.len() as libc::c_uint, std::ptr::null_mut());
    let mut sz = 0usize;
    if unsafe { libc::sysctl(mib.as_mut_ptr(), n, null, &mut sz, null, 0) } != 0 {
        return None;
    }
    let mut buf = vec![0u8; sz.min(262_144)];
    sz = buf.len();
    if unsafe { libc::sysctl(mib.as_mut_ptr(), n, buf.as_mut_ptr().cast(), &mut sz, null, 0) } != 0
    {
        return None;
    }
    buf.truncate(sz);
    Some(buf)
}

/// NUL-separated `argv` of `pid`.
#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "dragonfly"))]
fn bsd_proc_argv(pid: u32) -> Option<Vec<u8>> {
    let pid = pid as libc::c_int;
    #[cfg(not(target_os = "openbsd"))]
    {
        bsd_sysctl(&mut [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ARGS, pid])
    }
    // OpenBSD puts a NULL-terminated pointer table in front of the strings.
    #[cfg(target_os = "openbsd")]
    {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC_ARGS, pid, libc::KERN_PROC_ARGV];
        let raw = bsd_sysctl(&mut mib)?;
        let width = std::mem::size_of::<usize>();
        let null_at = raw.chunks_exact(width).position(|p| p.iter().all(|&b| b == 0))?;
        raw.get((null_at + 1) * width..).map(<[u8]>::to_vec)
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "dragonfly"))]
fn sysctl_parent_and_exe(pid: u32) -> Option<(u32, Option<PathBuf>)> {
    let want = std::mem::size_of::<libc::kinfo_proc>();
    let mut mib = vec![libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid as libc::c_int];
    #[cfg(target_os = "openbsd")]
    mib.extend([want as libc::c_int, 1]);
    let raw = bsd_sysctl(&mut mib).filter(|r| r.len() >= want)?;
    // SAFETY: the length covers one `kinfo_proc`, a plain C record.
    let kp = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast::<libc::kinfo_proc>()) };
    #[cfg(target_os = "freebsd")]
    if kp.ki_structsize <= 0 || (kp.ki_structsize as usize) > raw.len() {
        return None;
    }
    #[cfg(target_os = "freebsd")]
    let ppid = kp.ki_ppid;
    #[cfg(target_os = "dragonfly")]
    let ppid = kp.kp_ppid;
    #[cfg(target_os = "openbsd")]
    let ppid = kp.p_ppid;
    let ppid = u32::try_from(ppid).ok().filter(|&p| p > 1)?;
    #[cfg(not(target_os = "openbsd"))]
    let exe = {
        use std::os::unix::ffi::OsStringExt;
        let p = ppid as libc::c_int;
        bsd_sysctl(&mut [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PATHNAME, p]).map(
            |mut path| {
                path.retain(|&b| b != 0);
                PathBuf::from(OsString::from_vec(path))
            },
        )
    };
    // No exe-path `sysctl` on OpenBSD: trust only an absolute `argv[0]`, since a bare name says
    // nothing about which binary is running.
    #[cfg(target_os = "openbsd")]
    let exe = bsd_proc_argv(ppid).and_then(|argv| {
        let a0 = argv.split(|&b| b == 0).next().filter(|a| a.starts_with(b"/"))?;
        crate::sys::path_from_os_bytes(a0)
    });
    Some((ppid, exe))
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "dragonfly"))]
fn sysctl_collect_argv_git_scripts(ppid: u32, seen: &mut Vec<PathBuf>) {
    if let Some(argv) = bsd_proc_argv(ppid) {
        collect_argv_git_scripts(argv.split(|&b| b == 0).skip(1).take(3), seen);
    }
}

#[cfg(windows)]
fn windows_ancestor_chain(start_pid: u32) -> Vec<(u32, Option<PathBuf>)> {
    use std::os::windows::ffi::OsStringExt;
    type Handle = *mut std::ffi::c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(snap: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snap: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(h: Handle, f: u32, buf: *mut u16, sz: *mut u32) -> i32;
        fn CloseHandle(obj: Handle) -> i32;
    }

    let snap = unsafe { CreateToolhelp32Snapshot(0x2, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut parents = std::collections::HashMap::new();
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        parents.insert(entry.th32_process_id, entry.th32_parent_process_id);
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe {
        let _ = CloseHandle(snap);
    }

    let (mut out, mut p) = (Vec::with_capacity(8), start_pid);
    for _ in 0..8 {
        let Some(&ppid) = parents.get(&p).filter(|&&pp| pp != 0 && pp != p) else { break };
        let exe = unsafe {
            let h = OpenProcess(0x1000, 0, ppid);
            if h.is_null() {
                None
            } else {
                let (mut buf, mut len) = ([0u16; 2048], 2048u32);
                let ok =
                    QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0;
                let _ = CloseHandle(h);
                ok.then(|| PathBuf::from(OsString::from_wide(&buf[..(len as usize).min(2048)])))
            }
        };
        out.push((ppid, exe));
        p = ppid;
    }
    out
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
#[inline]
fn is_git_exe_name(exe: &Path) -> bool {
    exe.file_name().and_then(|s| s.to_str()).is_some_and(|n| n == "git" || n.starts_with("git-"))
}

#[cfg(windows)]
#[inline]
fn is_git_exe_name(exe: &Path) -> bool {
    exe.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
        n.eq_ignore_ascii_case("git.exe")
            || n.eq_ignore_ascii_case("git")
            || n.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("git-"))
    })
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    windows
))]
#[inline]
fn hop_done(ppid: u32, exe: Option<&Path>, tag_pid: u32, me: Option<&Path>) -> Option<bool> {
    if exe.is_some_and(|e| {
        is_git_exe_name(e)
            && !me.is_some_and(|m| same_file_identity(e, m))
            && is_confirmed_stock_git(e)
    }) {
        Some(false)
    } else if ppid == tag_pid {
        Some(true)
    } else {
        None
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    windows
))]
fn record_wrapper_exe(exe: PathBuf, me: Option<&Path>, seen: &mut Vec<PathBuf>) -> bool {
    if !me.is_some_and(|m| same_file_identity(&exe, m)) && !is_likely_wrapper_binary(&exe, true) {
        return false;
    }
    if !seen.iter().any(|s| same_file_identity(&exe, s)) {
        seen.push(exe);
    }
    true
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn collect_argv_git_scripts<'a>(args: impl Iterator<Item = &'a [u8]>, seen: &mut Vec<PathBuf>) {
    for arg in args {
        let Ok(s) = std::str::from_utf8(arg) else { continue };
        let ap = Path::new(s);
        if ap.file_name().and_then(|n| n.to_str()) == Some("git")
            && crate::sys::is_executable_file(ap)
            && is_likely_wrapper_binary(ap, true)
            && !seen.iter().any(|x| same_file_identity(ap, x))
        {
            seen.push(ap.to_path_buf());
        }
    }
}

pub(crate) fn is_unbroken_wrapper_chain(tag_pid: u32) -> bool {
    let cur = std::process::id();
    if cur == tag_pid {
        return true;
    }
    #[cfg(windows)]
    {
        let me = env::current_exe().ok();
        for (ppid, exe) in windows_ancestor_chain(cur) {
            if let Some(done) = hop_done(ppid, exe.as_deref(), tag_pid, me.as_deref()) {
                return done;
            }
        }
        false
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        {
            let (me, mut p) = (env::current_exe().ok(), cur);
            for _ in 0..8 {
                let Some(ppid) = linux_parent_pid(p) else { return false };
                let exe = fs::read_link(format!("/proc/{ppid}/exe")).ok();
                if let Some(done) = hop_done(ppid, exe.as_deref(), tag_pid, me.as_deref()) {
                    return done;
                }
                p = ppid;
            }
            false
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            let (me, mut p) = (env::current_exe().ok(), cur);
            for _ in 0..8 {
                let Some((ppid, exe)) = sysctl_parent_and_exe(p) else {
                    return p == cur && std::os::unix::process::parent_id() == tag_pid;
                };
                if let Some(done) = hop_done(ppid, exe.as_deref(), tag_pid, me.as_deref()) {
                    return done;
                }
                p = ppid;
            }
            false
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        {
            std::os::unix::process::parent_id() == tag_pid
        }
    }
}

pub(crate) fn collect_ancestor_wrapper_bins(seen: &mut Vec<PathBuf>) {
    #[cfg(target_os = "linux")]
    {
        let (me, mut p) = (env::current_exe().ok(), std::process::id());
        for _ in 0..8 {
            let Some(ppid) = linux_parent_pid(p) else { break };
            if let Ok(exe) = fs::read_link(format!("/proc/{ppid}/exe")) {
                if is_git_exe_name(&exe) {
                    if !record_wrapper_exe(exe, me.as_deref(), seen) {
                        break;
                    }
                } else if let Ok(cmd) = fs::read(format!("/proc/{ppid}/cmdline")) {
                    collect_argv_git_scripts(cmd.split(|&b| b == 0).skip(1).take(3), seen);
                }
            }
            p = ppid;
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        let (me, mut p) = (env::current_exe().ok(), std::process::id());
        for _ in 0..8 {
            let Some((ppid, exe_opt)) = sysctl_parent_and_exe(p) else { break };
            if let Some(exe) = exe_opt
                && is_git_exe_name(&exe)
            {
                if !record_wrapper_exe(exe, me.as_deref(), seen) {
                    break;
                }
            } else {
                sysctl_collect_argv_git_scripts(ppid, seen);
            }
            p = ppid;
        }
    }
    #[cfg(windows)]
    {
        let me = env::current_exe().ok();
        for (_, exe_opt) in windows_ancestor_chain(std::process::id()) {
            if let Some(exe) = exe_opt
                && is_git_exe_name(&exe)
                && !record_wrapper_exe(exe, me.as_deref(), seen)
            {
                break;
            }
        }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        windows
    )))]
    let _ = seen;
}

#[cfg(target_os = "macos")]
fn sysctl_collect_argv_git_scripts(ppid: u32, seen: &mut Vec<PathBuf>) {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, ppid as libc::c_int];
    let (mut sz, null) = (0usize, std::ptr::null_mut());
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, null, &mut sz, null, 0) } != 0
        || !(8..=262_144).contains(&sz)
    {
        return;
    }
    let mut buf = vec![0u8; sz];
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut sz, null, 0) } != 0
        || sz < 8
    {
        return;
    }
    buf.truncate(sz);
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 1 {
        return;
    }
    let rest = &buf[4..];
    let Some(mut cur) = rest.iter().position(|&b| b == 0) else { return };
    while cur < rest.len() && rest[cur] == 0 {
        cur += 1;
    }
    let argv = rest[cur..].split(|&b| b == 0).take((argc as usize).min(4)).skip(1);
    collect_argv_git_scripts(argv, seen);
}

pub(crate) fn is_confirmed_stock_git(p: &Path) -> bool {
    let is_os_stock_git_str = |s: &str| -> bool {
        matches!(
            s,
            "/usr/bin/git"
                | "/Library/Developer/CommandLineTools/usr/bin/git"
                | "/opt/homebrew/bin/git"
                | "/usr/local/bin/git"
        ) || (s.starts_with("/Applications/Xcode")
            && s.ends_with(".app/Contents/Developer/usr/bin/git"))
            || (s.starts_with("/opt/homebrew/Cellar/git/") && s.ends_with("/bin/git"))
            || (s.starts_with("/usr/local/Cellar/git/") && s.ends_with("/bin/git"))
    };
    let check_cand = |c: &Path, len: u64| -> bool {
        #[cfg(target_os = "macos")]
        if c == Path::new("/usr/bin/git")
            && !is_likely_wrapper_binary(c, false)
            && crate::sys::open_nonblocking_ro(c).is_ok_and(|mut f| {
                let mut m = [0u8; 4];
                f.read_exact(&mut m).is_ok()
                    && matches!(
                        m,
                        [0xcf, 0xfa, 0xed, 0xfe]
                            | [0xfe, 0xed, 0xfa, 0xcf]
                            | [0xca, 0xfe, 0xba, 0xbe]
                            | [0xbe, 0xba, 0xfe, 0xca]
                    )
            })
        {
            return true;
        }
        len >= 1_048_576 && !is_zgit_shim_binary(c)
    };
    if p.to_str().is_some_and(is_os_stock_git_str)
        && let Ok(sm) = fs::symlink_metadata(p)
        && sm.is_file()
    {
        return check_cand(p, sm.len());
    }
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon.to_str().is_some_and(is_os_stock_git_str)
        && fs::metadata(&canon).is_ok_and(|m| m.is_file() && check_cand(&canon, m.len()))
}

const MAX_SHIM_SCAN_BYTES: u64 = 128 * 1024 * 1024;

fn clean_bin_cache_slot(p: &Path, meta: &fs::Metadata, domain: u8) -> Option<(PathBuf, u64, u64)> {
    let table = cache_root_dir().filter(|d| d.is_dir())?.join("stock-git-bins");
    let secret = cache_secret_for_file(&table)?;
    let mut raw = Vec::with_capacity(128);
    raw.push(domain);
    raw.extend_from_slice(p.as_os_str().as_encoded_bytes());
    raw.push(0);
    raw.extend_from_slice(&meta.len().to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for v in [meta.dev(), meta.ino()] {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        for v in [meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()] {
            raw.extend_from_slice(&(v as u64).to_le_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        let ts_ns = |r: std::io::Result<std::time::SystemTime>| {
            r.ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos())
        };
        raw.extend_from_slice(&ts_ns(meta.modified()).to_le_bytes());
        raw.extend_from_slice(&ts_ns(meta.created()).to_le_bytes());
    }
    let key = keyed_fast_hash64(&secret, &raw) | 1;
    Some((table, key, ((key >> 1) % 256) * 8))
}

/// Keyed `(dev, ino, size, mtime, ctime)` cache (`256` 8-byte slots) for verified stock `git` bins.
/// Records a slot ONLY on `Some(false)` (verified clean EOF), never on `None` (transient I/O/FD error).
fn lookup_or_record_clean_git_bin(
    p: &Path,
    meta: &fs::Metadata,
    domain: u8,
    compute_is_wrapper: impl FnOnce() -> Option<bool>,
) -> bool {
    let slot = clean_bin_cache_slot(p, meta, domain);
    if let Some((ref table, key, at)) = slot {
        let mut seen = [0u8; 8];
        if open_private_ro(table).is_some_and(|f| {
            read_exact_at_file(&f, &mut seen, at).is_ok() && u64::from_le_bytes(seen) == key
        }) {
            return false;
        }
    }
    match compute_is_wrapper() {
        Some(true) => true,
        Some(false) => {
            if let Some((table, key, at)) = slot
                && let Ok(f) = open_private_rw(&table, false)
            {
                let _ = write_all_at_file(&f, &key.to_le_bytes(), at);
            }
            false
        }
        None => false,
    }
}

fn has_zgit_symlink_hop(p: &Path) -> bool {
    let mut cur = p.to_path_buf();
    for _ in 0..4 {
        let Ok(tgt) = fs::read_link(&cur) else { return false };
        if tgt.file_name().is_some_and(|n| {
            let b = n.as_encoded_bytes();
            b.eq_ignore_ascii_case(b"zgit") || b.eq_ignore_ascii_case(b"zgit.exe")
        }) {
            return true;
        }
        cur = if tgt.is_absolute() {
            tgt
        } else {
            cur.parent().map_or(tgt.clone(), |d| d.join(&tgt))
        };
    }
    false
}

/// Checks whether a regular file or symlink target `<= 128 MiB` embeds `ZGIT_SELF_MARKER`.
pub(crate) fn is_zgit_shim_binary(p: &Path) -> bool {
    if has_zgit_symlink_hop(p) {
        return true;
    }
    let Ok(meta) = fs::metadata(p) else { return false };
    if !meta.is_file() || !(16..=MAX_SHIM_SCAN_BYTES).contains(&meta.len()) {
        return false;
    }
    lookup_or_record_clean_git_bin(p, &meta, 1, || {
        let mut f = crate::sys::open_nonblocking_ro(p).ok()?;
        let fm = f.metadata().ok()?;
        (fm.is_file() && fm.len() == meta.len()).then_some(())?;
        stream_contains_self_marker(&mut f, &[]).ok()
    })
}

fn stream_contains_self_marker(f: &mut fs::File, seed_tail: &[u8]) -> std::io::Result<bool> {
    let (mut chunk, mut carry_len, mut total) = ([0u8; 64 * 1024], seed_tail.len().min(16), 0u64);
    if carry_len > 0 {
        chunk[..carry_len].copy_from_slice(&seed_tail[seed_tail.len() - carry_len..]);
    }
    while total <= MAX_SHIM_SCAN_BYTES {
        match f.read(&mut chunk[carry_len..]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                total += n as u64;
                let filled = carry_len + n;
                if contains_subslice(&chunk[..filled], &ZGIT_SELF_MARKER) {
                    return Ok(true);
                }
                let next_carry = filled.min(16);
                chunk.copy_within(filled - next_carry..filled, 0);
                carry_len = next_carry;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "oversize git binary"))
}

pub(crate) fn is_likely_wrapper_binary(p: &Path, from_path_search: bool) -> bool {
    if has_zgit_symlink_hop(p) {
        return true;
    }
    let Ok(meta) = fs::metadata(p) else { return false };
    if !meta.is_file() {
        return false;
    }
    lookup_or_record_clean_git_bin(p, &meta, if from_path_search { 3 } else { 2 }, || {
        let mut f = crate::sys::open_nonblocking_ro(p).ok()?;
        let fm = f.metadata().ok()?;
        let file_len = fm.len();
        (fm.is_file() && file_len == meta.len()).then_some(())?;
        let cap = file_len.min(256 * 1024) as usize;
        let (mut buf, mut filled) = (vec![0u8; cap], 0usize);
        while filled < cap {
            match f.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let slice = &buf[..filled];
        if (from_path_search && slice.starts_with(b"#!"))
            || contains_subslice(slice, &ZGIT_SELF_MARKER)
            || (file_len <= 256 * 1024 && slice.windows(4).any(|w| w.eq_ignore_ascii_case(b"zgit")))
        {
            return Some(true);
        }
        if (256 * 1024 + 1..=MAX_SHIM_SCAN_BYTES).contains(&file_len) && filled >= 16 {
            return stream_contains_self_marker(&mut f, &slice[filled - 16..]).ok();
        }
        Some(false)
    })
}

#[inline]
fn same_file_identity(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
        use std::os::unix::fs::MetadataExt;
        return ma.dev() == mb.dev() && ma.ino() == mb.ino();
    }
    #[cfg(not(unix))]
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    false
}

#[cfg(unix)]
#[inline]
fn meta_is_exec(p: &Path, m: &fs::Metadata) -> bool {
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
    m.is_file()
        && (m.permissions().mode() & 0o111) != 0
        && std::ffi::CString::new(p.as_os_str().as_bytes())
            .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 })
}

#[cfg(not(unix))]
#[inline]
fn meta_is_exec(_p: &Path, m: &fs::Metadata) -> bool {
    m.is_file()
}

pub(crate) fn resolve_real_git_binary(seen_bins: &[PathBuf]) -> Option<(PathBuf, bool)> {
    let (bin_name, bak_name) = if cfg!(windows) {
        ("git.exe", "git.exe.bak-pre-zgit")
    } else {
        ("git", "git.bak-pre-zgit")
    };
    let self_exe = env::current_exe().ok();
    #[cfg(unix)]
    let self_id = self_exe.as_deref().and_then(|me| {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(me).ok().map(|m| (m.dev(), m.ino()))
    });
    let is_self_meta = |m: &fs::Metadata, c: &Path| -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = c;
            self_id == Some((m.dev(), m.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = m;
            self_exe.as_deref().is_some_and(|me| same_file_identity(c, me))
        }
    };
    let is_any_zgit = |m: &fs::Metadata, c: &Path| -> bool {
        if is_self_meta(m, c) || has_zgit_symlink_hop(c) {
            return true;
        }
        (16..=MAX_SHIM_SCAN_BYTES).contains(&m.len())
            && lookup_or_record_clean_git_bin(c, m, 1, || {
                let mut f = crate::sys::open_nonblocking_ro(c).ok()?;
                let fm = f.metadata().ok()?;
                (fm.is_file() && fm.len() == m.len()).then_some(())?;
                stream_contains_self_marker(&mut f, &[]).ok()
            })
    };
    let classify = |c: &Path, m: &fs::Metadata| -> (bool, bool) {
        if is_any_zgit(m, c) {
            return (true, true);
        }
        let count = seen_bins.iter().filter(|s| same_file_identity(c, s)).count();
        (count > 0 && count >= if is_likely_wrapper_binary(c, true) { 1 } else { 2 }, false)
    };

    if let Some(p) = env::var_os("ZGIT_GIT_BIN").map(PathBuf::from)
        && fs::metadata(&p).is_ok_and(|m| meta_is_exec(&p, &m) && !classify(&p, &m).0)
    {
        return Some((p, false));
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            let Ok(m) = fs::metadata(&cand).ok().filter(|m| meta_is_exec(&cand, m)).ok_or(())
            else {
                continue;
            };
            let (skip_cand, cand_is_zgit) = classify(&cand, &m);
            if !skip_cand {
                return Some((cand, true));
            }
            if cand_is_zgit {
                let bak = dir.join(bak_name);
                if fs::metadata(&bak).is_ok_and(|rm| {
                    meta_is_exec(&bak, &rm)
                        && !classify(&bak, &rm).0
                        && !is_likely_wrapper_binary(&bak, false)
                }) {
                    return Some((bak, true));
                }
            }
        }
    }
    #[cfg(unix)]
    for fb in ["/usr/bin/git", "/bin/git", "/usr/local/bin/git", "/opt/homebrew/bin/git"] {
        let p = Path::new(fb);
        if fs::metadata(p).is_ok_and(|m| meta_is_exec(p, &m) && !classify(p, &m).0) {
            return Some((p.to_path_buf(), false));
        }
    }
    None
}
