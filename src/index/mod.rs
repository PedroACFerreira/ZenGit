//! `ZGITIDX1` zero-copy `mmap` 9-domain Bloom + DAG index, pure-Rust Git repo/config/ref
//! resolver, lazy `64 KiB`/`4 KiB` NH-SipHash block authenticator, and multi-core streaming builder.

mod build;
mod cache;
mod extract;
mod mapped;
mod probe;
mod reach;
mod refs;
mod repo;
mod walk;
mod walk_treesame;

pub(crate) use self::{
    build::{
        ensure_oids_indexed, load_or_update_index, open_pending_head_window, set_active_warm_repos,
    },
    cache::{
        enforce_cache_budget, inspect_zgidx_entry, is_newer_authentic_zgidx,
        maybe_spawn_background_autowarm,
    },
    mapped::{MappedIndex, QueryPolicy},
    probe::PathSet,
    refs::is_valid_git_ref_name as refs_is_valid_git_ref_name,
    repo::{RepoContext, history_overridden_loose, scan_dircache_bytes},
    walk::PathWalkResult,
};

pub(super) const MAGIC: &[u8; 8] = b"ZGITIDX1";
pub(crate) const WALK_MAGIC: &[u8; 8] = b"ZGITWLK5";
pub(super) const META_MAGIC: &[u8; 8] = b"ZGITMET2";
pub(super) const FP_MAGIC: &[u8; 8] = b"ZGITFPV1";
pub const FORMAT_VERSION: u32 = 44;
pub(super) const HEADER_LEN: usize = 80;
pub(super) const TS34_MASK: u64 = (1u64 << 34) - 1;
pub(super) const GEN_MAX: u32 = (1u32 << 30) - 1;
pub(super) const CORE_BLOCK_SHIFT: usize = 16;
/// `64 KiB` per independently authenticated core-table block (`oids`, `meta`, `graph`, `walk`).
pub(super) const CORE_BLOCK_BYTES: usize = 1 << CORE_BLOCK_SHIFT;
pub(super) const WORDS_BLOCK_SHIFT: usize = 9;
/// `512` `u64` words (`4 KiB`, 1 OS page) per independently authenticated Bloom block.
pub(super) const WORDS_BLOCK_U64: usize = 1 << WORDS_BLOCK_SHIFT;
pub(super) const BUILD_BATCH_SIZE: usize = 8;
pub(super) const BUILD_CHANNEL_BATCHES: usize = 8;
pub(super) const NONE_CID: u32 = 0x7fff_ffff;
pub(super) const PARENT_UNINDEXED_BIT: u32 = 0x8000_0000;

pub const COMMIT_FLAG_SATURATED: u16 = 1 << 0;
pub const COMMIT_FLAG_MERGE: u16 = 1 << 1;
pub const COMMIT_FLAG_ICASE_FOLD: u16 = 1 << 2;
pub const COMMIT_FLAG_SHORT_SKIP: u16 = 1 << 3;
pub const COMMIT_FLAG_RENAME_HEAVY: u16 = 1 << 4;
pub const COMMIT_FLAG_HAS_RENAMES: u16 = 1 << 5;
pub const COMMIT_FLAG_CONTENT_SAT: u16 = 1 << 6;
pub const COMMIT_FLAG_COPY_HEAVY: u16 = 1 << 7;
pub const COMMIT_FLAG_HAS_COPIES: u16 = 1 << 8;
pub const COMMIT_FLAG_META_SAT: u16 = 1 << 9;
pub const COMMIT_FLAG_DIFF_LINE_SKIP: u16 = 1 << 10;
pub const COMMIT_FLAG_BIN_ASCII: u16 = 1 << 11;
pub const COMMIT_FLAG_MOD_COPY_SRC: u16 = 1 << 12;

pub const REPO_FLAG_WARN_GITATTR: u32 = 1 << 2;
pub const REPO_FLAG_CLOCK_SKEW: u32 = 1 << 3;
pub const REPO_FLAG_HAS_GITLINKS: u32 = 1 << 4;
pub const REPO_FLAG_HAD_COMMIT_GRAPH: u32 = 1 << 5;
pub const REPO_FLAG_MAY_NEED_ASTEXTPLAIN: u32 = 1 << 6;
pub const REPO_FLAG_MAIN_WALK_LINEAR: u32 = 1 << 7;
pub const REPO_FLAG_COMPLETE_DAG: u32 = 1 << 8;
pub const REPO_FLAG_TOUCHES_HEAVY_DIR: u32 = 1 << 9;

pub(super) const SHORT_GRAM_BYTE_BUDGET: usize = 8_192;
pub(super) const DIFF_LINE_BYTE_BUDGET: usize = 131_072;
pub(super) const ADD_DEL_DIFF_LINE_BUDGET: usize = 24_576;
pub(super) const FAST_DEDUP_LIMIT: usize = 73_728;
/// `2^18` words (`2 MiB` = `16M` bits) folded down by halves while bit density `<= 53%`.
pub(super) const MAX_BLOOM_WORDS: usize = 262_144;
pub(super) const MAX_COMMIT_CONTENT_BYTES: usize = 2 * 1024 * 1024 * 1024;
pub(super) const MAX_MERGE_CONTENT_BYTES: usize = 256 * 1024 * 1024;
pub(super) const MAX_INDEXED_BLOB_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_CHANGED_FILES_PER_COMMIT: usize = 262_144;

use crate::{
    auth::{HeaderTagFields, keyed_fast_hash64, keyed_header_tag},
    odb::Oid20,
};

#[inline]
pub(super) const fn weighted_cand_words(nw: usize, fl: u16) -> usize {
    if (fl & (COMMIT_FLAG_SATURATED | COMMIT_FLAG_CONTENT_SAT)) != 0 && nw < 256 { 256 } else { nw }
}

#[inline]
pub(super) fn checked_align8(x: usize) -> Option<usize> {
    x.checked_add(7).map(|v| v & !7)
}

pub(super) fn table_offsets(nc: usize, hw: usize) -> Option<(usize, usize, usize, usize)> {
    let mo = checked_align8(HEADER_LEN.checked_add(nc.checked_mul(20)?)?)?;
    let go = checked_align8(mo.checked_add(nc.checked_mul(8)?)?)?;
    let wo = checked_align8(go.checked_add(nc.checked_mul(16)?)?)?;
    let wdo = checked_align8(wo.checked_add(hw.checked_mul(4)?)?)?;
    Some((mo, go, wo, wdo))
}

pub(super) fn header_tag(
    secret: &[u8; 32],
    (nc, hw, bw): (usize, usize, usize),
    head: &Oid20,
    (core_tag, words_tag): (u64, u64),
    (cg_fp, repo_flags, shallow_fp): (u32, u32, u32),
) -> u64 {
    keyed_header_tag(
        secret,
        HeaderTagFields {
            format_version: FORMAT_VERSION,
            nc,
            hw,
            bw,
            head,
            core_tag,
            words_tag,
            cg_fp,
            repo_flags,
            shallow_fp,
        },
    )
}

#[inline]
pub(super) fn bit_test(bits: &[u64], idx: usize) -> bool {
    (bits[idx >> 6] & (1u64 << (idx & 63))) != 0
}

#[inline]
pub(super) fn bit_set(bits: &mut [u64], idx: usize) -> bool {
    let mask = 1u64 << (idx & 63);
    let slot = &mut bits[idx >> 6];
    let fresh = (*slot & mask) == 0;
    *slot |= mask;
    fresh
}

pub(super) fn hash_u64_tags(
    secret: &[u8; 32],
    tags: impl ExactSizeIterator<Item = u64>,
) -> (Vec<u8>, u64) {
    let mut bytes = Vec::with_capacity(tags.len() * 8);
    for t in tags {
        bytes.extend_from_slice(&t.to_le_bytes());
    }
    let mac = keyed_fast_hash64(secret, &bytes);
    (bytes, mac)
}

pub(super) fn try_ficlone(src: &mut std::fs::File, dst: &mut std::fs::File) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::{
            io::{Seek, SeekFrom},
            os::fd::AsRawFd,
        };
        #[allow(clippy::unnecessary_cast)]
        let ok = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE as _, src.as_raw_fd()) == 0 };
        if !ok {
            let _ = src.seek(SeekFrom::Start(0));
            let _ = dst.set_len(0);
            let _ = dst.seek(SeekFrom::Start(0));
        }
        ok
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src, dst);
        false
    }
}

pub(crate) fn cached_canonical_git_bin(git_bin: &std::path::Path) -> Option<std::path::PathBuf> {
    static CACHE: std::sync::OnceLock<(std::path::PathBuf, Option<std::path::PathBuf>)> =
        std::sync::OnceLock::new();
    let compute = |p: &std::path::Path| {
        let clean = crate::sys::strip_win_verbatim(p.to_path_buf());
        std::fs::canonicalize(&clean)
            .ok()
            .map(crate::sys::strip_win_verbatim)
            .filter(|c| c != &clean)
    };
    let (cached_in, cached_out) = CACHE.get_or_init(|| (git_bin.to_path_buf(), compute(git_bin)));
    if cached_in == git_bin { cached_out.clone() } else { compute(git_bin) }
}

#[cfg(not(windows))]
fn brew_cellar_etc_gitconfig(bin: &std::path::Path) -> Option<std::path::PathBuf> {
    let bin_dir = bin.parent().filter(|d| d.file_name().is_some_and(|n| n == "bin"))?;
    let git_pkg =
        bin_dir.parent()?.parent().filter(|d| d.file_name().is_some_and(|n| n == "git"))?;
    let cellar = git_pkg.parent().filter(|d| d.file_name().is_some_and(|n| n == "Cellar"))?;
    let brew_prefix = cellar.parent().filter(|p| !p.as_os_str().is_empty())?;
    Some(brew_prefix.join("etc/gitconfig"))
}

pub(super) fn push_unambiguous_system_config_paths(
    git_bin: &std::path::Path,
    out: &mut Vec<std::path::PathBuf>,
) -> bool {
    #[cfg(not(windows))]
    {
        let canon = cached_canonical_git_bin(git_bin);
        let resolved = canon.as_deref().unwrap_or(git_bin);
        if let Some(brew_etc) = brew_cellar_etc_gitconfig(resolved) {
            out.push(brew_etc);
            return true;
        }
        #[cfg(not(target_os = "macos"))]
        if matches!(resolved.to_str(), Some("/usr/bin/git" | "/bin/git")) {
            out.push(std::path::PathBuf::from("/etc/gitconfig"));
            return true;
        }
        #[cfg(target_os = "macos")]
        {
            if resolved == std::path::Path::new("/opt/homebrew/bin/git") {
                out.push(std::path::PathBuf::from("/opt/homebrew/etc/gitconfig"));
                return true;
            }
            if resolved == std::path::Path::new("/usr/local/bin/git") {
                out.push(std::path::PathBuf::from("/usr/local/etc/gitconfig"));
                return true;
            }
        }
        false
    }
    #[cfg(windows)]
    {
        push_system_config_paths(git_bin, out)
    }
}

pub(super) fn push_system_config_paths(
    git_bin: &std::path::Path,
    out: &mut Vec<std::path::PathBuf>,
) -> bool {
    #[cfg(not(windows))]
    {
        let mut push_unique = |p: std::path::PathBuf| {
            if !out.contains(&p) {
                out.push(p);
            }
        };
        push_unique(std::path::PathBuf::from("/etc/gitconfig"));
        let canon = cached_canonical_git_bin(git_bin);
        for bin in [Some(git_bin), canon.as_deref()].into_iter().flatten() {
            if let Some(brew_etc) = brew_cellar_etc_gitconfig(bin) {
                push_unique(brew_etc);
            }
            if let Some(prefix) = bin
                .parent()
                .filter(|d| d.file_name().is_some_and(|n| n == "bin"))
                .and_then(std::path::Path::parent)
                .filter(|p| !matches!(p.to_str(), Some("" | "/" | "/usr")))
            {
                push_unique(prefix.join("etc/gitconfig"));
                #[cfg(target_os = "macos")]
                push_unique(prefix.join("share/git-core/gitconfig"));
            }
        }
        #[cfg(target_os = "linux")]
        push_unique(std::path::PathBuf::from("/home/linuxbrew/.linuxbrew/etc/gitconfig"));
        #[cfg(target_os = "macos")]
        {
            for p in ["/opt/homebrew/etc/gitconfig", "/usr/local/etc/gitconfig"] {
                push_unique(std::path::PathBuf::from(p));
            }
            if git_bin == std::path::Path::new("/usr/bin/git")
                || canon.as_deref() == Some(std::path::Path::new("/usr/bin/git"))
            {
                for p in [
                    "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
                    "/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig",
                    "/Library/Developer/CommandLineTools/usr/etc/gitconfig",
                    "/Applications/Xcode.app/Contents/Developer/usr/etc/gitconfig",
                ] {
                    push_unique(std::path::PathBuf::from(p));
                }
            }
        }
        true
    }
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("PROGRAMDATA").filter(|s| !s.is_empty()) {
            let p = std::path::PathBuf::from(pd).join("Git").join("config");
            if !out.contains(&p) {
                out.push(p);
            }
        }
        let mut found_etc = false;
        let git_bin_clean = crate::sys::strip_win_verbatim(git_bin.to_path_buf());
        let canon = cached_canonical_git_bin(git_bin);
        for bin in [Some(git_bin_clean.as_path()), canon.as_deref()].into_iter().flatten() {
            if let Some(p1) = bin.parent().and_then(std::path::Path::parent) {
                for p in [
                    Some(p1.join("etc").join("gitconfig")),
                    p1.parent().map(|p2| p2.join("etc").join("gitconfig")),
                ]
                .into_iter()
                .flatten()
                {
                    if p.is_file() {
                        found_etc = true;
                    }
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
        if !found_etc {
            for bin in [Some(git_bin_clean.as_path()), canon.as_deref()].into_iter().flatten() {
                if let Some(shims) = bin.parent()
                    && shims
                        .file_name()
                        .and_then(std::ffi::OsStr::to_str)
                        .is_some_and(|n| n.eq_ignore_ascii_case("shims"))
                    && let Some(scoop_root) = shims.parent()
                {
                    for app in ["git", "mingit"] {
                        let p = scoop_root
                            .join("apps")
                            .join(app)
                            .join("current")
                            .join("etc")
                            .join("gitconfig");
                        if p.is_file() {
                            found_etc = true;
                            if !out.contains(&p) {
                                out.push(p);
                            }
                        }
                    }
                }
            }
        }
        if !found_etc {
            for (var, rel) in [
                ("ProgramFiles", &["Git", "etc", "gitconfig"][..]),
                ("ProgramW6432", &["Git", "etc", "gitconfig"][..]),
                ("LocalAppData", &["Programs", "Git", "etc", "gitconfig"][..]),
            ] {
                if let Some(root) = std::env::var_os(var).filter(|s| !s.is_empty()) {
                    let mut p = std::path::PathBuf::from(root);
                    for seg in rel {
                        p.push(seg);
                    }
                    if p.is_file() {
                        found_etc = true;
                        if !out.contains(&p) {
                            out.push(p);
                        }
                    }
                }
            }
        }
        found_etc
    }
}

#[cfg(windows)]
pub(super) fn win_all_dirs_owned_by_user(dirs: &[Option<&std::path::Path>]) -> bool {
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, ptr::null_mut as null};
    type P = *mut c_void;
    type Q = *mut P;
    type W = *const u16;
    #[repr(C)]
    struct TokenUser {
        sid: P,
        _attrs: u32,
    }
    #[repr(C)]
    struct TokenOwner {
        owner: P,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> P;
        fn CloseHandle(h: P) -> i32;
        fn LocalFree(h: P) -> P;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(p: P, acc: u32, tok: Q) -> i32;
        fn GetTokenInformation(t: P, cls: u32, buf: P, len: u32, out: *mut u32) -> i32;
        fn GetNamedSecurityInfoW(n: W, t: u32, i: u32, o: Q, g: Q, d: Q, s: Q, sd: Q) -> u32;
        fn EqualSid(a: P, b: P) -> i32;
        fn CreateWellKnownSid(ty: u32, dom: P, sid: P, sz: *mut u32) -> i32;
        fn CheckTokenMembership(tok: P, sid: P, is_member: *mut i32) -> i32;
    }
    let mut tok = null();
    if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut tok) } == 0 || tok.is_null() {
        return false;
    }
    let query_tok = |cls: u32, min_sz: usize| -> Option<Vec<usize>> {
        let mut need = 0u32;
        let _ = unsafe { GetTokenInformation(tok, cls, null(), 0, &mut need) };
        if (need as usize) < min_sz || need > 65_536 {
            return None;
        }
        let mut buf = vec![0usize; (need as usize).div_ceil(size_of::<usize>())];
        let blen = (buf.len() * size_of::<usize>()) as u32;
        let ok =
            unsafe { GetTokenInformation(tok, cls, buf.as_mut_ptr().cast(), blen, &mut need) != 0 };
        ok.then_some(buf)
    };
    let user_buf = query_tok(1, size_of::<TokenUser>());
    let owner_buf = query_tok(4, size_of::<TokenOwner>());
    let _ = unsafe { CloseHandle(tok) };
    let user_sid =
        user_buf.as_ref().map_or(null(), |b| unsafe { (*b.as_ptr().cast::<TokenUser>()).sid });
    let owner_sid =
        owner_buf.as_ref().map_or(null(), |b| unsafe { (*b.as_ptr().cast::<TokenOwner>()).owner });
    let mut admin_sid_buf = [0u64; 9];
    let mut admin_sid_sz = size_of::<[u64; 9]>() as u32;
    let admin_sid_ptr: P = admin_sid_buf.as_mut_ptr().cast();
    let mut is_admin = 0i32;
    let has_admin_sid = unsafe {
        CreateWellKnownSid(26, null(), admin_sid_ptr, &mut admin_sid_sz) != 0
            && CheckTokenMembership(null(), admin_sid_ptr, &mut is_admin) != 0
            && is_admin != 0
    };
    !user_sid.is_null()
        && dirs.iter().copied().flatten().all(|p| {
            let clean = crate::sys::strip_win_verbatim(p.to_path_buf());
            let mut w: Vec<u16> = clean.as_os_str().encode_wide().collect();
            if w.is_empty() || w.contains(&0) {
                return false;
            }
            w.push(0);
            let (mut own, mut sd) = (null(), null());
            let rc = unsafe {
                GetNamedSecurityInfoW(w.as_ptr(), 1, 1, &mut own, null(), null(), null(), &mut sd)
            };
            let eq = rc == 0
                && !own.is_null()
                && unsafe {
                    EqualSid(own, user_sid) != 0
                        || (!owner_sid.is_null() && EqualSid(own, owner_sid) != 0)
                        || (has_admin_sid && EqualSid(own, admin_sid_ptr) != 0)
                };
            if !sd.is_null() {
                unsafe {
                    let _ = LocalFree(sd);
                }
            }
            eq
        })
}
