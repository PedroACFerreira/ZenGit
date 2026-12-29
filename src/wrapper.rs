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

/// Embedded marker inside `.rodata` used to recognize another `zgit` binary (including large debug,
/// Mach-O, or PE builds up to `16 MiB` via zero-copy `Mmap` scan) without loop recursion.
/// Keep `black_box(&ZGIT_SELF_MARKER)` in `main()` so `lto = true, strip = true` retains `.rodata`.
#[used]
pub(crate) static ZGIT_SELF_MARKER: [u8; 16] = *b"ZGIT_SELF_9F4A2C";

pub(crate) fn tag_seen_bins(seen_bins: &[PathBuf]) -> Option<OsString> {
    env::join_paths(seen_bins).ok().map(|j| {
        let mut tagged = OsString::from(format!("{}=", std::process::id()));
        tagged.push(j);
        tagged
    })
}

#[cfg(target_os = "macos")]
fn macos_parent_and_exe(pid: u32) -> Option<(u32, Option<PathBuf>)> {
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
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;
    let mut bsi = ProcBsdShortInfo::default();
    let need = std::mem::size_of::<ProcBsdShortInfo>() as libc::c_int;
    let got = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut bsi as *mut ProcBsdShortInfo).cast(),
            need,
        )
    };
    if got < need || bsi.pbsi_ppid <= 1 {
        return None;
    }
    let ppid = bsi.pbsi_ppid;
    let mut path_buf = [0u8; 4096];
    let plen = unsafe {
        proc_pidpath(
            ppid as libc::c_int,
            path_buf.as_mut_ptr().cast(),
            path_buf.len() as u32,
        )
    };
    let exe = (plen > 0 && (plen as usize) <= path_buf.len())
        .then(|| PathBuf::from(OsString::from_vec(path_buf[..plen as usize].to_vec())));
    Some((ppid, exe))
}

#[cfg(windows)]
fn windows_ancestor_chain(start_pid: u32) -> Vec<(u32, Option<PathBuf>)> {
    use std::os::windows::ffi::OsStringExt;
    type Handle = *mut std::ffi::c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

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
        fn CreateToolhelp32Snapshot(flags: u32, th32_process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(object: Handle) -> i32;
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut parents = std::collections::HashMap::new();
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            parents.insert(entry.th32_process_id, entry.th32_parent_process_id);
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }

    let mut out = Vec::with_capacity(8);
    let mut p = start_pid;
    for _ in 0..8 {
        let Some(&ppid) = parents.get(&p) else { break };
        if ppid == 0 || ppid == p {
            break;
        }
        let exe = unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, ppid);
            if h.is_null() {
                None
            } else {
                let mut buf = [0u16; 2048];
                let mut len = buf.len() as u32;
                let ok =
                    QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0;
                let _ = CloseHandle(h);
                ok.then(|| {
                    PathBuf::from(OsString::from_wide(&buf[..(len as usize).min(buf.len())]))
                })
            }
        };
        out.push((ppid, exe));
        p = ppid;
    }
    out
}

pub(crate) fn is_unbroken_wrapper_chain(tag_pid: u32) -> bool {
    let cur = std::process::id();
    if cur == tag_pid {
        return true;
    }
    #[cfg(windows)]
    {
        let self_exe = env::current_exe().ok();
        for (ppid, exe_opt) in windows_ancestor_chain(cur) {
            if let Some(exe) = exe_opt
                && exe.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
                    n.eq_ignore_ascii_case("git.exe")
                        || n.eq_ignore_ascii_case("git")
                        || n.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("git-"))
                })
                && !self_exe
                    .as_deref()
                    .is_some_and(|me| same_file_identity(&exe, me))
                && is_confirmed_stock_git(&exe)
            {
                return false;
            }
            if ppid == tag_pid {
                return true;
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
            let self_exe = env::current_exe().ok();
            let mut p = cur;
            for _ in 0..8 {
                let Ok(stat) = fs::read_to_string(format!("/proc/{p}/stat")) else {
                    return false;
                };
                let Some(rparen) = stat.rfind(')') else {
                    return false;
                };
                let Some(ppid_s) = stat[rparen + 2..].split_whitespace().nth(1) else {
                    return false;
                };
                let Ok(ppid) = ppid_s.parse::<u32>() else {
                    return false;
                };
                if ppid <= 1 {
                    return false;
                }
                if let Ok(exe) = fs::read_link(format!("/proc/{ppid}/exe"))
                    && exe
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n == "git" || n.starts_with("git-"))
                    && !self_exe
                        .as_deref()
                        .is_some_and(|me| same_file_identity(&exe, me))
                    && is_confirmed_stock_git(&exe)
                {
                    return false;
                }
                if ppid == tag_pid {
                    return true;
                }
                p = ppid;
            }
            false
        }
        #[cfg(target_os = "macos")]
        {
            let self_exe = env::current_exe().ok();
            let mut p = cur;
            for _ in 0..8 {
                let Some((ppid, exe_opt)) = macos_parent_and_exe(p) else {
                    return p == cur && std::os::unix::process::parent_id() == tag_pid;
                };
                if let Some(exe) = exe_opt
                    && exe
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n == "git" || n.starts_with("git-"))
                    && !self_exe
                        .as_deref()
                        .is_some_and(|me| same_file_identity(&exe, me))
                    && is_confirmed_stock_git(&exe)
                {
                    return false;
                }
                if ppid == tag_pid {
                    return true;
                }
                p = ppid;
            }
            false
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            std::os::unix::process::parent_id() == tag_pid
        }
    }
}

pub(crate) fn collect_ancestor_wrapper_bins(seen: &mut Vec<PathBuf>) {
    #[cfg(target_os = "linux")]
    {
        let self_exe = env::current_exe().ok();
        let mut p = std::process::id();
        for _ in 0..8 {
            let Ok(stat) = fs::read_to_string(format!("/proc/{p}/stat")) else {
                break;
            };
            let Some(rparen) = stat.rfind(')') else { break };
            let Some(ppid) = stat[rparen + 2..]
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok())
            else {
                break;
            };
            if ppid <= 1 {
                break;
            }
            if let Ok(exe) = fs::read_link(format!("/proc/{ppid}/exe")) {
                let is_git_name = exe
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == "git" || n.starts_with("git-"));
                if is_git_name {
                    if !self_exe
                        .as_deref()
                        .is_some_and(|me| same_file_identity(&exe, me))
                        && !is_likely_wrapper_binary(&exe, true)
                    {
                        break;
                    }
                    if !seen.iter().any(|s| same_file_identity(&exe, s)) {
                        seen.push(exe);
                    }
                } else if let Ok(cmd) = fs::read(format!("/proc/{ppid}/cmdline")) {
                    for arg in cmd.split(|&b| b == 0).skip(1).take(3) {
                        if let Ok(s) = std::str::from_utf8(arg) {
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
                }
            }
            p = ppid;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let self_exe = env::current_exe().ok();
        let mut p = std::process::id();
        for _ in 0..8 {
            let Some((ppid, exe_opt)) = macos_parent_and_exe(p) else {
                break;
            };
            if let Some(exe) = exe_opt {
                let is_git_name = exe
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == "git" || n.starts_with("git-"));
                if is_git_name {
                    if !self_exe
                        .as_deref()
                        .is_some_and(|me| same_file_identity(&exe, me))
                        && !is_likely_wrapper_binary(&exe, true)
                    {
                        break;
                    }
                    if !seen.iter().any(|s| same_file_identity(&exe, s)) {
                        seen.push(exe);
                    }
                } else {
                    for ap in macos_proc_argv_git_scripts(ppid) {
                        if !seen.iter().any(|x| same_file_identity(&ap, x)) {
                            seen.push(ap);
                        }
                    }
                }
            }
            p = ppid;
        }
    }
    #[cfg(windows)]
    {
        let self_exe = env::current_exe().ok();
        for (_, exe_opt) in windows_ancestor_chain(std::process::id()) {
            if let Some(exe) = exe_opt
                && exe.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
                    n.eq_ignore_ascii_case("git.exe")
                        || n.eq_ignore_ascii_case("git")
                        || n.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("git-"))
                })
            {
                if !self_exe
                    .as_deref()
                    .is_some_and(|me| same_file_identity(&exe, me))
                    && !is_likely_wrapper_binary(&exe, true)
                {
                    break;
                }
                if !seen.iter().any(|s| same_file_identity(&exe, s)) {
                    seen.push(exe);
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let _ = seen;
}

#[cfg(target_os = "macos")]
fn macos_proc_argv_git_scripts(ppid: u32) -> Vec<PathBuf> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, ppid as libc::c_int];
    let mut size: libc::size_t = 0;
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || !(8..=262_144).contains(&size)
    {
        return Vec::new();
    }
    let mut buf = vec![0u8; size];
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size < 8
    {
        return Vec::new();
    }
    buf.truncate(size);
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 1 {
        return Vec::new();
    }
    let rest = &buf[4..];
    let Some(exec_nul) = rest.iter().position(|&b| b == 0) else {
        return Vec::new();
    };
    let mut cur = exec_nul;
    while cur < rest.len() && rest[cur] == 0 {
        cur += 1;
    }
    let mut out = Vec::new();
    for arg in rest[cur..]
        .split(|&b| b == 0)
        .take((argc as usize).min(4))
        .skip(1)
    {
        if let Ok(s) = std::str::from_utf8(arg) {
            let ap = Path::new(s);
            if ap.file_name().and_then(|n| n.to_str()) == Some("git")
                && crate::sys::is_executable_file(ap)
                && is_likely_wrapper_binary(ap, true)
            {
                out.push(ap.to_path_buf());
            }
        }
    }
    out
}

pub(crate) fn is_confirmed_stock_git(p: &Path) -> bool {
    let is_os_stock_git_str = |s: &str| -> bool {
        s == "/usr/bin/git"
            || s == "/Library/Developer/CommandLineTools/usr/bin/git"
            || s == "/opt/homebrew/bin/git"
            || s == "/usr/local/bin/git"
            || (s.starts_with("/Applications/Xcode")
                && s.ends_with(".app/Contents/Developer/usr/bin/git"))
            || (s.starts_with("/opt/homebrew/Cellar/git/") && s.ends_with("/bin/git"))
            || (s.starts_with("/usr/local/Cellar/git/") && s.ends_with("/bin/git"))
    };
    #[cfg(target_os = "macos")]
    let is_apple_system_xcrun_git = |cand: &Path| -> bool {
        if cand != Path::new("/usr/bin/git") || is_likely_wrapper_binary(cand, false) {
            return false;
        }
        let Ok(mut f) = crate::sys::open_nonblocking_ro(cand) else {
            return false;
        };
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic).is_ok()
            && matches!(
                magic,
                [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
            )
    };
    if let Some(s) = p.to_str()
        && is_os_stock_git_str(s)
        && let Ok(sm) = fs::symlink_metadata(p)
        && sm.is_file()
    {
        #[cfg(target_os = "macos")]
        if is_apple_system_xcrun_git(p) {
            return true;
        }
        return sm.len() >= 1_048_576 && !is_zgit_shim_binary(p);
    }
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let Some(s) = canon.to_str() else {
        return false;
    };
    #[cfg(target_os = "macos")]
    if is_apple_system_xcrun_git(&canon) {
        return true;
    }
    is_os_stock_git_str(s)
        && fs::metadata(&canon).is_ok_and(|m| m.is_file() && m.len() >= 1_048_576)
        && !is_zgit_shim_binary(&canon)
}

/// Keyed `(dev, ino, size, mtime, ctime)` cache for verified non-wrapper stock `git` binaries
/// (`256` 8-byte slots = `2 KiB` inside existing `cache_root_dir`), avoiding repeated `~5 MiB`
/// `.rodata` scans of `/usr/bin/git` on every invocation while immediately invalidating on any
/// upgrade, append, overwrite, `chmod`, or atomic rename.
fn lookup_or_record_clean_git_bin(
    p: &Path,
    meta: &fs::Metadata,
    domain: u8,
    compute_is_wrapper: impl FnOnce() -> bool,
) -> bool {
    const SLOTS: u64 = 256;
    let cache_entry = (|| -> Option<(PathBuf, u64, u64)> {
        let dir = cache_root_dir().filter(|d| d.is_dir())?;
        let table = dir.join("stock-git-bins");
        let secret = cache_secret_for_file(&table)?;
        let mut raw = Vec::with_capacity(128);
        raw.push(domain);
        raw.extend_from_slice(p.as_os_str().as_encoded_bytes());
        raw.push(0);
        raw.extend_from_slice(&meta.len().to_le_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            raw.extend_from_slice(&meta.dev().to_le_bytes());
            raw.extend_from_slice(&meta.ino().to_le_bytes());
            raw.extend_from_slice(&meta.mtime().to_le_bytes());
            raw.extend_from_slice(&meta.mtime_nsec().to_le_bytes());
            raw.extend_from_slice(&meta.ctime().to_le_bytes());
            raw.extend_from_slice(&meta.ctime_nsec().to_le_bytes());
        }
        #[cfg(not(unix))]
        {
            let mod_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let cre_ns = meta
                .created()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            raw.extend_from_slice(&mod_ns.to_le_bytes());
            raw.extend_from_slice(&cre_ns.to_le_bytes());
        }
        let key = keyed_fast_hash64(&secret, &raw) | 1;
        let at = (key % SLOTS) * 8;
        Some((table, key, at))
    })();

    if let Some((ref table, key, at)) = cache_entry {
        let mut seen = [0u8; 8];
        if let Some(f) = open_private_ro(table)
            && read_exact_at_file(&f, &mut seen, at).is_ok()
            && u64::from_le_bytes(seen) == key
        {
            return false;
        }
    }

    let is_wrapper = compute_is_wrapper();
    if !is_wrapper
        && let Some((table, key, at)) = cache_entry
        && let Ok(f) = open_private_rw(&table, false)
    {
        let _ = write_all_at_file(&f, &key.to_le_bytes(), at);
    }
    is_wrapper
}

/// Checks whether a regular file `<= 16 MiB` embeds `ZGIT_SELF_MARKER` via bounded streaming reads
/// (avoiding `mmap` `SIGBUS` hazards if an external candidate binary is concurrently truncated).
pub(crate) fn is_zgit_shim_binary(p: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() < 16 || meta.len() > 16 * 1024 * 1024 {
        return false;
    }
    lookup_or_record_clean_git_bin(p, &meta, 1, || {
        let Ok(mut f) = crate::sys::open_nonblocking_ro(p) else {
            return false;
        };
        stream_contains_self_marker(&mut f, &[0u8; 0])
    })
}

fn stream_contains_self_marker(f: &mut fs::File, seed_tail: &[u8]) -> bool {
    let mut chunk = [0u8; 64 * 1024];
    let mut carry_len = seed_tail.len().min(16);
    if carry_len > 0 {
        chunk[..carry_len].copy_from_slice(&seed_tail[seed_tail.len() - carry_len..]);
    }
    let mut total_read = 0usize;
    loop {
        if total_read > 16 * 1024 * 1024 {
            return false;
        }
        match f.read(&mut chunk[carry_len..]) {
            Ok(0) => return false,
            Ok(n) => {
                total_read += n;
                let window = &chunk[..carry_len + n];
                if contains_subslice(window, &ZGIT_SELF_MARKER) {
                    return true;
                }
                let next_carry = window.len().min(16);
                let mut tmp = [0u8; 16];
                tmp[..next_carry].copy_from_slice(&window[window.len() - next_carry..]);
                chunk[..next_carry].copy_from_slice(&tmp[..next_carry]);
                carry_len = next_carry;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

pub(crate) fn is_likely_wrapper_binary(p: &Path, from_path_search: bool) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let domain = if from_path_search { 3u8 } else { 2u8 };
    lookup_or_record_clean_git_bin(p, &meta, domain, || {
        let file_len = meta.len();
        let Ok(mut f) = crate::sys::open_nonblocking_ro(p) else {
            return false;
        };
        // `ZGIT_SELF_MARKER` lives in `.rodata` (~53 KiB release ELF), while unstripped debug or
        // PE/Mach-O builds up to 16 MiB may place `.rdata`/`__const` past 256 KiB.
        let cap = file_len.min(256 * 1024) as usize;
        let mut buf = vec![0u8; cap];
        let mut filled = 0usize;
        while filled < cap {
            match f.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        let slice = &buf[..filled];
        if (from_path_search && slice.starts_with(b"#!"))
            || contains_subslice(slice, &ZGIT_SELF_MARKER)
        {
            return true;
        }
        if file_len > 256 * 1024
            && file_len <= 16 * 1024 * 1024
            && filled >= 16
            && stream_contains_self_marker(&mut f, &slice[filled - 16..])
        {
            return true;
        }
        file_len <= 256 * 1024 && slice.windows(4).any(|w| w.eq_ignore_ascii_case(b"zgit"))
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

pub(crate) fn resolve_real_git_binary(seen_bins: &[PathBuf]) -> Option<(PathBuf, bool)> {
    let bin_name = if cfg!(windows) { "git.exe" } else { "git" };
    let bak_name = if cfg!(windows) {
        "git.exe.bak-pre-zgit"
    } else {
        "git.bak-pre-zgit"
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
            self_exe
                .as_deref()
                .is_some_and(|me| same_file_identity(c, me))
        }
    };
    let meta_is_exec = |m: &fs::Metadata| -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            m.is_file() && (m.permissions().mode() & 0o111) != 0
        }
        #[cfg(not(unix))]
        {
            m.is_file()
        }
    };
    let skipped_with_meta = |c: &Path, m: &fs::Metadata| -> bool {
        if is_self_meta(m, c) {
            return true;
        }
        if seen_bins.is_empty() {
            return false;
        }
        let count = seen_bins
            .iter()
            .filter(|s| same_file_identity(c, s))
            .count();
        if count == 0 {
            return false;
        }
        // `#!` wrappers & `zgit` copies skip after 1 hop; unconfirmed compiled binaries allow 1
        // re-entry (so Nix/Homebrew/Conda `git` hooks calling `zgit` still use the user's `git`)
        // and skip on >=2 returns (breaking any compiled launcher loop, even >=1 MiB).
        count
            >= if is_likely_wrapper_binary(c, true) {
                1
            } else {
                2
            }
    };

    if let Some(p) = env::var_os("ZGIT_GIT_BIN").map(PathBuf::from)
        && let Ok(m) = fs::metadata(&p)
        && meta_is_exec(&m)
        && !skipped_with_meta(&p, &m)
    {
        return Some((p, false));
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin_name);
            let Ok(m) = fs::metadata(&cand) else { continue };
            if !meta_is_exec(&m) {
                continue;
            }
            if !skipped_with_meta(&cand, &m) {
                return Some((cand, true));
            }
            // Our shim took this place on PATH: the git it replaced is the one the user chose.
            if is_self_meta(&m, &cand) {
                let replaced = dir.join(bak_name);
                if let Ok(rm) = fs::metadata(&replaced)
                    && meta_is_exec(&rm)
                    && !skipped_with_meta(&replaced, &rm)
                    && !is_likely_wrapper_binary(&replaced, false)
                {
                    return Some((replaced, true));
                }
            }
        }
    }
    #[cfg(unix)]
    for fb in [
        "/usr/bin/git",
        "/bin/git",
        "/usr/local/bin/git",
        "/opt/homebrew/bin/git",
    ] {
        let p = Path::new(fb);
        if let Ok(m) = fs::metadata(p)
            && meta_is_exec(&m)
            && !skipped_with_meta(p, &m)
        {
            return Some((p.to_path_buf(), false));
        }
    }
    None
}
