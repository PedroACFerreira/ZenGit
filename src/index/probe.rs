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
pub(super) const fn is_short_gram(g: TaggedGram) -> bool {
    matches!((g >> 32) as u8, DOM_LINE_G2 | DOM_LINE_G3)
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
        out.push(compile_query_gram(g));
        if is_short_gram(g) {
            out.push(compile_query_gram(g | SHORT_DUAL_BIT));
        }
    }
    out
}

pub(super) fn compile_probe(plan: &NeedlePlan) -> Option<CompiledProbe> {
    let NeedlePlan::Indexed(brs) = plan else { return None };
    let uses_short = brs.iter().flatten().copied().any(is_short_gram);
    let branches = brs.iter().map(|br| expand_branch_grams(br)).collect();
    let long_only_branches = uses_short
        .then(|| {
            brs.iter()
                .map(|br| {
                    let v: Vec<_> = br
                        .iter()
                        .copied()
                        .filter(|&g| !is_short_gram(g))
                        .map(compile_query_gram)
                        .collect();
                    (!v.is_empty()).then_some(v)
                })
                .collect::<Option<Vec<_>>>()
        })
        .flatten();
    Some(CompiledProbe { branches, long_only_branches, uses_short })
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
                && repo.git_dir.parent().is_some_and(|p| p == repo.common_git_dir.join("worktrees"))
        };
        if pathspecs.is_empty()
            || repo.cfg.is_bare
            || repo.cfg.has_custom_worktree
            || !valid_git_layout
            || repo.work_base.starts_with(&repo.git_dir)
            || repo.work_base.starts_with(&repo.common_git_dir)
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
        let prefix = repo.work_base.strip_prefix(wt_root).ok()?;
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
