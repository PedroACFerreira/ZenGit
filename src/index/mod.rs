//! `ZGITIDX1` zero-copy `mmap` 8-domain Bloom + DAG index, pure-Rust Git repo/config/ref
//! resolver, lazy `4 KiB` NH-SipHash block authenticator, and multi-core streaming builder.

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
pub const FORMAT_VERSION: u32 = 40;
pub(super) const HEADER_LEN: usize = 80;
pub(super) const TS34_MASK: u64 = (1u64 << 34) - 1;
pub(super) const GEN_MAX: u32 = (1u32 << 30) - 1;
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
    auth::{HeaderTagFields, keyed_header_tag},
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
