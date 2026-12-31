//! Compiled `ZGITIDX1` Bloom query probes (`QueryGram`, `CompiledProbe`, `PathSet`) and
//! minimum-cost fallback probe selection (`CheapProbeTracker`).

use std::{
    env,
    ffi::OsString,
    path::{Component, Path},
};

use crate::{
    auth::{fast_hash64, mix64},
    cli::LogPlan,
    needle::{
        DOM_COPY_G4, DOM_DIFF_LINE_G4, DOM_JUNCTION_G4, DOM_LINE_G2, DOM_LINE_G3, DOM_PATH_DIR,
        DOM_PATH_FILE, NeedlePlan, TaggedGram, gram_rarity_cost, tag_gram,
    },
    odb::Oid20,
};

use super::{COMMIT_FLAG_MERGE, MappedIndex, RepoContext};

pub(super) const SHORT_DUAL_BIT: u64 = 1u64 << 35;

#[derive(Clone, Copy, Debug)]
pub(super) struct QueryGram {
    pub h32: u64,
    pub mask: u64,
}

#[inline]
pub(super) const fn is_short_gram(g: TaggedGram) -> bool {
    matches!((g >> 32) as u8, DOM_LINE_G2 | DOM_LINE_G3)
}

#[inline]
pub(super) const fn is_diff_line_g4(g: TaggedGram) -> bool {
    ((g >> 32) as u8) == DOM_DIFF_LINE_G4
}

#[inline]
pub(super) const fn is_print_ws_byte(b: u8) -> bool {
    matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

#[inline]
fn gram_is_ascii_printable(g: TaggedGram) -> bool {
    let raw = (g as u32).to_le_bytes();
    match (g >> 32) as u8 {
        DOM_JUNCTION_G4 | DOM_DIFF_LINE_G4 | DOM_COPY_G4 => raw.into_iter().all(is_print_ws_byte),
        DOM_LINE_G3 => raw[..3].iter().copied().all(is_print_ws_byte),
        DOM_LINE_G2 => raw[..2].iter().copied().all(is_print_ws_byte),
        _ => true,
    }
}

#[inline]
pub(super) fn compile_query_gram(g: TaggedGram) -> QueryGram {
    let h = mix64(g);
    QueryGram {
        h32: h as u32 as u64,
        mask: (1u64 << ((h >> 32) & 63)) | (1u64 << ((h >> 38) & 63)) | (1u64 << ((h >> 44) & 63)),
    }
}

#[inline]
pub(super) fn path_payloads4(path: &[u8]) -> [u32; 4] {
    let h1 = fast_hash64(path);
    let h2 = mix64(h1.wrapping_add(0x9e37_79b9_7f4a_7c15));
    [h1 as u32, (h1 >> 32) as u32, h2 as u32, (h2 >> 32) as u32]
}

#[inline]
pub(super) fn compile_path_grams4(dom: u8, p4: [u32; 4]) -> [QueryGram; 4] {
    p4.map(|p| compile_query_gram(tag_gram(dom, p)))
}

#[derive(Clone)]
pub(super) struct CompiledProbe {
    pub branches: Vec<Vec<QueryGram>>,
    pub diff_g4_branches: Option<Vec<Vec<QueryGram>>>,
    pub long_only_branches: Option<Vec<Vec<QueryGram>>>,
    pub copy_g4_branches: Option<Vec<Vec<QueryGram>>>,
    pub uses_short: bool,
    pub uses_diff_g4: bool,
    pub ascii_printable: bool,
}

impl CompiledProbe {
    #[inline]
    pub(super) fn lead_hash32(&self) -> Option<u32> {
        self.branches.first()?.first().map(|qg| qg.h32 as u32)
    }
}

#[inline]
fn gram_probe_sort_key(g: TaggedGram, qg: QueryGram) -> u32 {
    let dom_tier: u32 = match (g >> 32) as u8 {
        DOM_DIFF_LINE_G4 => 0,
        DOM_LINE_G3 => 2,
        DOM_LINE_G2 => 3,
        _ => 1,
    };
    let bit_pen = 3u32.saturating_sub(qg.mask.count_ones());
    (dom_tier << 24) | (bit_pen << 16) | u32::from(gram_rarity_cost(g))
}

fn expand_branch_grams(br: &[TaggedGram]) -> Vec<QueryGram> {
    let mut keyed = Vec::with_capacity(br.len() + 2);
    for &g in br {
        let qg = compile_query_gram(g);
        keyed.push((gram_probe_sort_key(g, qg), qg));
        if is_short_gram(g) {
            let dual = compile_query_gram(g | SHORT_DUAL_BIT);
            keyed.push((gram_probe_sort_key(g, dual), dual));
        }
    }
    keyed.sort_unstable_by_key(|&(k, _)| k);
    keyed.into_iter().map(|(_, qg)| qg).collect()
}

fn filter_probe_branches(
    brs: &[Vec<TaggedGram>],
    keep: fn(TaggedGram) -> Option<TaggedGram>,
) -> Option<Vec<Vec<QueryGram>>> {
    brs.iter()
        .map(|br| {
            let mut keyed: Vec<_> = br
                .iter()
                .copied()
                .filter_map(keep)
                .map(|g| {
                    let qg = compile_query_gram(g);
                    (gram_probe_sort_key(g, qg), qg)
                })
                .collect();
            keyed.sort_unstable_by_key(|&(k, _)| k);
            (!keyed.is_empty()).then(|| keyed.into_iter().map(|(_, qg)| qg).collect())
        })
        .collect()
}

pub(super) fn compile_probe(plan: &NeedlePlan) -> Option<CompiledProbe> {
    let NeedlePlan::Indexed(brs) = plan else { return None };
    let uses_short = brs.iter().flatten().copied().any(is_short_gram);
    let uses_diff_g4 = brs.iter().flatten().copied().any(is_diff_line_g4);
    let ascii_printable = brs.iter().flatten().copied().all(gram_is_ascii_printable);
    let branches = brs.iter().map(|br| expand_branch_grams(br)).collect();
    let diff_g4_branches = uses_short
        .then(|| filter_probe_branches(brs, |g| (!is_short_gram(g)).then_some(g)))
        .flatten();
    let long_only_branches = (uses_short || uses_diff_g4)
        .then(|| {
            filter_probe_branches(brs, |g| (!is_short_gram(g) && !is_diff_line_g4(g)).then_some(g))
        })
        .flatten();
    let copy_g4_branches = filter_probe_branches(brs, |g| match (g >> 32) as u8 {
        DOM_JUNCTION_G4 => Some(tag_gram(DOM_COPY_G4, g as u32)),
        d if d != DOM_DIFF_LINE_G4 && d != DOM_LINE_G3 && d != DOM_LINE_G2 => Some(g),
        _ => None,
    });
    Some(CompiledProbe {
        branches,
        diff_g4_branches,
        long_only_branches,
        copy_g4_branches,
        uses_short,
        uses_diff_g4,
        ascii_printable,
    })
}

#[derive(Clone, Debug)]
pub(super) struct PathSpecItem {
    pub comps: Vec<Vec<u8>>,
    pub file_grams: Option<[QueryGram; 4]>,
    pub dir_grams: [QueryGram; 4],
    pub dir_only: bool,
}

#[derive(Clone, Debug)]
pub struct PathSet {
    pub(super) specs: Vec<PathSpecItem>,
    pub exact: bool,
}

impl PathSet {
    pub fn compile(plan: &LogPlan, repo: &RepoContext) -> Option<Self> {
        Self::compile_raw(&plan.global_args, &plan.pathspecs, repo)
    }

    pub fn compile_raw(
        global_args: &[OsString],
        pathspecs: &[OsString],
        repo: &RepoContext,
    ) -> Option<Self> {
        let valid_git_layout = if crate::sys::path_eq(&repo.git_dir, &repo.common_git_dir) {
            repo.git_dir.file_name().is_some_and(|n| n == ".git")
        } else {
            repo.common_git_dir.file_name().is_some_and(|n| n == ".git")
                && repo
                    .git_dir
                    .parent()
                    .is_some_and(|p| crate::sys::path_eq(p, &repo.common_git_dir.join("worktrees")))
        };
        if pathspecs.is_empty()
            || repo.cfg.is_bare
            || repo.cfg.has_custom_worktree
            || !valid_git_layout
            || crate::sys::path_starts_with(&repo.work_base, &repo.git_dir)
            || crate::sys::path_starts_with(&repo.work_base, &repo.common_git_dir)
            || global_args.iter().any(|a| {
                let b = a.as_encoded_bytes();
                b.ends_with(b"-pathspecs")
                    || b == b"--bare"
                    || b.starts_with(b"--work-tree")
                    || b.starts_with(b"--git-dir")
                    || b.starts_with(b"--separate-git-dir")
            })
            || [
                "GIT_LITERAL_PATHSPECS",
                "GIT_GLOB_PATHSPECS",
                "GIT_NOGLOB_PATHSPECS",
                "GIT_ICASE_PATHSPECS",
                "GIT_WORK_TREE",
                "GIT_DIR",
            ]
            .into_iter()
            .any(|v| env::var_os(v).is_some())
        {
            return None;
        }
        let wt_root = repo.worktree_root.as_deref()?;
        let prefix = crate::sys::path_strip_prefix(&repo.work_base, wt_root)?;
        if repo.cfg.effective_precompose_unicode()
            && (!prefix.as_os_str().as_encoded_bytes().is_ascii()
                || pathspecs.iter().any(|p| !p.as_encoded_bytes().is_ascii()))
        {
            return None;
        }
        let mut base_comps: Vec<Vec<u8>> = Vec::new();
        for c in prefix.components() {
            match c {
                Component::Normal(os) => {
                    let cb = os.as_encoded_bytes();
                    if cb.is_empty()
                        || (cfg!(windows) && (cb.contains(&b'/') || cb.contains(&b'\\')))
                    {
                        return None;
                    }
                    base_comps.push(cb.to_vec());
                }
                Component::CurDir => {}
                _ => return None,
            }
        }

        let mut specs = Vec::with_capacity(pathspecs.len());
        let mut exact = true;
        for raw in pathspecs {
            if Path::new(raw).is_absolute() {
                return None;
            }
            let b = raw.as_encoded_bytes();
            if b.is_empty()
                || b[0] == b':'
                || b[0] == b'/'
                || (cfg!(windows) && (b.get(1) == Some(&b':') || b.contains(&b'\\')))
                || b.split(|&x| x == b'/').any(|c| c == b"..")
            {
                return None;
            }
            let mut lit = b;
            let mut dir_only = b.ends_with(b"/") || b == b"." || b.ends_with(b"/.");
            let mut wild = false;
            if let Some(g) = b.iter().position(|c| matches!(c, b'*' | b'?' | b'[' | b'\\')) {
                lit = &b[..b[..g].iter().rposition(|&c| c == b'/')?];
                dir_only = true;
                wild = true;
                exact = false;
            }
            let mut comps = base_comps.clone();
            for c in lit.split(|&x| x == b'/') {
                match c {
                    b"" | b"." => {}
                    b".." => return None,
                    _ => comps.push(c.to_vec()),
                }
            }
            if comps.is_empty() {
                return None;
            }
            let p4 = path_payloads4(&comps.join(&b'/'));
            specs.push(PathSpecItem {
                comps,
                file_grams: (!wild).then(|| compile_path_grams4(DOM_PATH_FILE, p4)),
                dir_grams: compile_path_grams4(DOM_PATH_DIR, p4),
                dir_only,
            });
        }
        Some(Self { specs, exact })
    }

    pub fn exact_repo_paths(&self) -> Option<Vec<(Vec<u8>, bool)>> {
        self.exact.then(|| self.specs.iter().map(|s| (s.comps.join(&b'/'), s.dir_only)).collect())
    }
}

#[derive(Default)]
pub(super) struct CheapProbeTracker {
    best: Option<(usize, Oid20)>,
    fallback_non_empty: Option<(usize, Oid20)>,
    fallback_empty: Option<Oid20>,
}

impl CheapProbeTracker {
    #[inline]
    pub fn done(&self) -> bool {
        self.best.is_some_and(|(nw, _)| nw == 1)
    }

    #[inline]
    pub fn observe_cid(&mut self, idx: &MappedIndex, cid: usize) {
        if self.done() {
            return;
        }
        let (_, nw, fl) = idx.meta_at(cid);
        if nw == 0 {
            self.fallback_empty.get_or_insert_with(|| idx.oid_at(cid));
            return;
        }
        let slot = if (fl & COMMIT_FLAG_MERGE) == 0 {
            &mut self.best
        } else {
            &mut self.fallback_non_empty
        };
        if slot.is_none_or(|(b_nw, _)| nw < b_nw) {
            *slot = Some((nw, idx.oid_at(cid)));
        }
    }

    #[inline]
    pub fn finish(self) -> Option<Oid20> {
        self.best.or(self.fallback_non_empty).map(|(_, o)| o).or(self.fallback_empty)
    }
}
