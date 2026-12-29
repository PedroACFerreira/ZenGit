//! Compiled `ZGITIDX1` Bloom query probes (`QueryGram`, `CompiledProbe`, `PathSet`) and
//! minimum-cost fallback probe selection (`CheapProbeTracker`).

use std::{env, ffi::OsString, path::Path};

use crate::{
    auth::{fast_hash64, mix64},
    cli::LogPlan,
    needle::{
        DOM_LINE_G2, DOM_LINE_G3, DOM_PATH_DIR, DOM_PATH_FILE, NeedlePlan, TaggedGram, tag_gram,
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
    pub long_only_branches: Option<Vec<Vec<QueryGram>>>,
    pub uses_short: bool,
}

fn expand_branch_grams(br: &[TaggedGram]) -> Vec<QueryGram> {
    let mut out = Vec::with_capacity(br.len() + 2);
    for &g in br {
        let dom = (g >> 32) as u8;
        out.push(compile_query_gram(g));
        if dom == DOM_LINE_G2 || dom == DOM_LINE_G3 {
            out.push(compile_query_gram(g | SHORT_DUAL_BIT));
        }
    }
    out
}

pub(super) fn compile_probe(plan: &NeedlePlan) -> Option<CompiledProbe> {
    match plan {
        NeedlePlan::Indexed(brs) => {
            let uses_short = brs.iter().flatten().any(|&g| {
                let dom = (g >> 32) as u8;
                dom == DOM_LINE_G2 || dom == DOM_LINE_G3
            });
            let branches = brs.iter().map(|br| expand_branch_grams(br)).collect();
            let long_only_branches = if uses_short {
                let mut lb = Vec::with_capacity(brs.len());
                let mut all_non_empty = true;
                for br in brs {
                    let long_gs: Vec<QueryGram> = br
                        .iter()
                        .copied()
                        .filter(|&g| {
                            let dom = (g >> 32) as u8;
                            dom != DOM_LINE_G2 && dom != DOM_LINE_G3
                        })
                        .map(compile_query_gram)
                        .collect();
                    if long_gs.is_empty() {
                        all_non_empty = false;
                        break;
                    }
                    lb.push(long_gs);
                }
                all_non_empty.then_some(lb)
            } else {
                None
            };
            Some(CompiledProbe {
                branches,
                long_only_branches,
                uses_short,
            })
        }
        NeedlePlan::Unindexed => None,
    }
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
        let valid_git_layout = if repo.git_dir == repo.common_git_dir {
            repo.git_dir.file_name().is_some_and(|n| n == ".git")
        } else {
            repo.common_git_dir.file_name().is_some_and(|n| n == ".git")
                && repo
                    .git_dir
                    .parent()
                    .is_some_and(|p| p == repo.common_git_dir.join("worktrees"))
        };
        if pathspecs.is_empty()
            || repo.cfg.is_bare
            || repo.cfg.has_custom_worktree
            || !valid_git_layout
            || repo.work_base.starts_with(&repo.git_dir)
            || repo.work_base.starts_with(&repo.common_git_dir)
        {
            return None;
        }
        for a in global_args {
            let b = a.as_encoded_bytes();
            if b.ends_with(b"-pathspecs")
                || b == b"--bare"
                || b.starts_with(b"--work-tree")
                || b.starts_with(b"--git-dir")
                || b.starts_with(b"--separate-git-dir")
            {
                return None;
            }
        }
        for v in [
            "GIT_LITERAL_PATHSPECS",
            "GIT_GLOB_PATHSPECS",
            "GIT_NOGLOB_PATHSPECS",
            "GIT_ICASE_PATHSPECS",
            "GIT_WORK_TREE",
            "GIT_DIR",
        ] {
            if env::var_os(v).is_some() {
                return None;
            }
        }
        let wt_root = repo.worktree_root.as_deref()?;
        let prefix = repo.work_base.strip_prefix(wt_root).ok()?;
        if repo.cfg.effective_precompose_unicode()
            && !prefix.as_os_str().as_encoded_bytes().is_ascii()
        {
            return None;
        }
        let mut base_comps: Vec<Vec<u8>> = Vec::new();
        for c in prefix.components() {
            match c {
                std::path::Component::Normal(os) => {
                    let cb = os.as_encoded_bytes();
                    if cb.is_empty()
                        || (cfg!(windows) && (cb.contains(&b'/') || cb.contains(&b'\\')))
                    {
                        return None;
                    }
                    base_comps.push(cb.to_vec());
                }
                std::path::Component::CurDir => {}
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
            {
                return None;
            }
            let tail_dot = b == b"." || b.ends_with(b"/.");
            let mut lit = b;
            let mut dir_only = b.ends_with(b"/") || tail_dot;
            let mut wild = false;
            if let Some(g) = b
                .iter()
                .position(|c| matches!(c, b'*' | b'?' | b'[' | b'\\'))
            {
                let slash = b[..g].iter().rposition(|&c| c == b'/')?;
                lit = &b[..slash];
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
            let joined = comps.join(&b'/');
            let p4 = path_payloads4(&joined);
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
        if !self.exact {
            return None;
        }
        Some(
            self.specs
                .iter()
                .map(|s| (s.comps.join(&b'/'), s.dir_only))
                .collect(),
        )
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
            if self.fallback_empty.is_none() {
                self.fallback_empty = Some(idx.oid_at(cid));
            }
            return;
        }
        if (fl & COMMIT_FLAG_MERGE) == 0 {
            if self.best.is_none_or(|(b_nw, _)| nw < b_nw) {
                self.best = Some((nw, idx.oid_at(cid)));
            }
        } else if self.fallback_non_empty.is_none_or(|(b_nw, _)| nw < b_nw) {
            self.fallback_non_empty = Some((nw, idx.oid_at(cid)));
        }
    }

    #[inline]
    pub fn finish(self) -> Option<Oid20> {
        self.best
            .or(self.fallback_non_empty)
            .map(|(_, o)| o)
            .or(self.fallback_empty)
    }
}
