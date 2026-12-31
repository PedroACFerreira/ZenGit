//! Zero-copy Git tree parser (`TreeIter`), canonical tree diffing, path lookup,
//! `ls-tree` / `show` rendering, and submodule (`0o160000` gitlink) mode helpers.

use std::{cmp::Ordering, sync::Arc};

use super::{EMPTY_TREE_OID, GitOdb, MAX_TREE_DEPTH, ObjKind, Oid20, TLS_CACHE, format_hex_oid};

#[derive(Clone, Debug)]
pub enum FileChange {
    Added { mode: u32, new_oid: Oid20 },
    Deleted { mode: u32, old_oid: Oid20 },
    Modified { old_mode: u32, new_mode: u32, old_oid: Oid20, new_oid: Oid20 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeDiffOutcome {
    Ok,
    Saturated,
    MissingObject,
}

#[derive(Clone, Debug)]
pub struct PathFileChange {
    pub path: Vec<u8>,
    pub change: FileChange,
}

#[derive(Clone, Copy, Debug)]
pub struct LsTreeOpts {
    pub recurse: bool,
    pub only_trees: bool,
    pub show_trees_on_recurse: bool,
    pub name_only: bool,
    pub nul_term: bool,
    pub max_entries: usize,
}

#[inline]
pub fn is_gitlink_mode(mode: u32) -> bool {
    (mode & 0o170000) == 0o160000
}

#[inline]
pub fn is_tree_mode(mode: u32) -> bool {
    (mode & 0o170000) == 0o040000
}

#[inline]
pub fn canon_git_mode(mode: u32) -> u32 {
    match mode & 0o170000 {
        0o040000 => 0o040000,
        0o120000 => 0o120000,
        0o100000 => {
            if (mode & 0o100) != 0 {
                0o100755
            } else {
                0o100644
            }
        }
        _ => 0o160000,
    }
}

#[inline]
fn canon_mode_type_prefix(cm: u32) -> Option<&'static [u8]> {
    match cm {
        0o040000 => Some(b"040000 tree "),
        0o100644 => Some(b"100644 blob "),
        0o100755 => Some(b"100755 blob "),
        0o120000 => Some(b"120000 blob "),
        0o160000 => Some(b"160000 commit "),
        _ => None,
    }
}

#[inline]
fn push_path_comp(path_buf: &mut Vec<u8>, comp: &[u8]) -> usize {
    let saved = path_buf.len();
    if saved > 0 {
        path_buf.push(b'/');
    }
    path_buf.extend_from_slice(comp);
    saved
}

struct TreeEntry<'a> {
    mode: u32,
    name: &'a [u8],
    oid: Oid20,
}

struct TreeIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TreeIter<'a> {
    #[inline]
    fn next_entry(&mut self) -> Result<Option<TreeEntry<'a>>, ()> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let (mut mode, m_start) = (0u32, self.pos);
        while self.pos < self.buf.len() && self.buf[self.pos] != b' ' {
            let d = self.buf[self.pos];
            if !(b'0'..=b'7').contains(&d) || self.pos - m_start >= 7 {
                return Err(());
            }
            mode = (mode << 3) | ((d - b'0') as u32);
            self.pos += 1;
        }
        if self.pos == m_start
            || self.pos >= self.buf.len()
            || !matches!(mode & 0o170000, 0o040000 | 0o100000 | 0o120000 | 0o160000)
        {
            return Err(());
        }
        self.pos += 1;
        let n_start = self.pos;
        #[cfg(unix)]
        {
            let rem = &self.buf[n_start..];
            let p = unsafe { libc::memchr(rem.as_ptr() as *const libc::c_void, 0, rem.len()) };
            if p.is_null() {
                return Err(());
            }
            self.pos = n_start + (p as usize - rem.as_ptr() as usize);
        }
        #[cfg(not(unix))]
        while self.pos < self.buf.len() && self.buf[self.pos] != 0 {
            self.pos += 1;
        }
        if self.pos == n_start || self.pos + 21 > self.buf.len() {
            return Err(());
        }
        let name = &self.buf[n_start..self.pos];
        let oid: Oid20 = self.buf[self.pos + 1..self.pos + 21].try_into().unwrap();
        self.pos += 21;
        Ok(Some(TreeEntry { mode: canon_git_mode(mode), name, oid }))
    }
}

#[inline]
fn git_tree_name_cmp(n1: &[u8], dir1: bool, n2: &[u8], dir2: bool) -> Ordering {
    let common = n1.len().min(n2.len());
    n1[..common].cmp(&n2[..common]).then_with(|| {
        let c1 = n1.get(common).copied().or_else(|| dir1.then_some(b'/'));
        let c2 = n2.get(common).copied().or_else(|| dir2.then_some(b'/'));
        c1.cmp(&c2)
    })
}

impl GitOdb {
    pub fn read_tree(&self, oid: &Oid20) -> Option<Arc<Vec<u8>>> {
        if let Some(hit) = TLS_CACHE.with(|c| {
            let mut tc = c.borrow_mut();
            tc.bind(self.odb_id);
            tc.trees.get(oid, |v| v.len())
        }) {
            return Some(hit);
        }
        let (kind, buf) = self.read_object(oid)?;
        if kind != ObjKind::Tree {
            return None;
        }
        TLS_CACHE.with(|c| {
            let mut tc = c.borrow_mut();
            tc.bind(self.odb_id);
            tc.trees.put(*oid, Arc::clone(&buf), buf.len());
        });
        Some(buf)
    }

    pub fn diff_trees_with_paths_checked(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        max_files: usize,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        self.diff_trees_with_paths_filtered(old_t, new_t, max_files, None, out)
    }

    pub fn diff_trees_with_paths_filtered(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        max_files: usize,
        exact_paths: Option<&[(Vec<u8>, bool)]>,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        let mut path_buf = Vec::with_capacity(128);
        self.diff_trees_depth(old_t, new_t, 0, max_files, exact_paths, &mut path_buf, out)
    }

    /// Resolves `comps` (`["src", "core", "planner.rs"]`) under `root_tree`.
    /// Returns `None` if any tree object could not be read/parsed; `Some(None)` if the path is
    /// absent (or an empty directory); `Some(Some((mode, oid)))` if present (`dir_only` requires `040000`).
    pub fn lookup_tree_path_entry(
        &self,
        root_tree: &Oid20,
        comps: &[&[u8]],
        dir_only: bool,
    ) -> Option<Option<(u32, Oid20)>> {
        if comps.is_empty() || *root_tree == EMPTY_TREE_OID {
            return Some(None);
        }
        let mut cur_oid = *root_tree;
        for (idx, &target) in comps.iter().enumerate() {
            let is_last = idx + 1 == comps.len();
            let buf = self.read_tree(&cur_oid)?;
            let mut it = TreeIter { buf: &buf, pos: 0 };
            let mut found = None;
            while let Some(e) = it.next_entry().ok()? {
                if e.name == target {
                    found = Some((e.mode, e.oid));
                    break;
                }
                if git_tree_name_cmp(e.name, false, target, true) == Ordering::Greater {
                    break;
                }
            }
            let Some((mode, oid)) = found else { return Some(None) };
            if is_last {
                if (is_tree_mode(mode) && oid == EMPTY_TREE_OID)
                    || (dir_only && !is_tree_mode(mode) && !is_gitlink_mode(mode))
                {
                    return Some(None);
                }
                return Some(Some((canon_git_mode(mode), oid)));
            }
            if !is_tree_mode(mode) || oid == EMPTY_TREE_OID {
                return Some(None);
            }
            cur_oid = oid;
        }
        Some(None)
    }

    /// Formats a parsed tree object identically to `git show <spec>` (`show_spec = Some(spec)`)
    /// or `git cat-file -p <tree>` (`show_spec = None`). Defers (`None`) if any entry name
    /// requires C-style quoting (`< 0x20`, `>= 0x7f`, `'\\'`, `'"'`).
    pub fn render_tree_entries(tree_bytes: &[u8], show_spec: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(tree_bytes.len().saturating_mul(2).max(64));
        if let Some(spec) = show_spec {
            out.extend_from_slice(b"tree ");
            out.extend_from_slice(spec);
            out.extend_from_slice(b"\n\n");
        }
        let mut it = TreeIter { buf: tree_bytes, pos: 0 };
        while let Some(e) = it.next_entry().ok()? {
            if e.name.is_empty()
                || e.name.iter().any(|&b| !(0x20..0x7f).contains(&b) || b == b'\\' || b == b'"')
            {
                return None;
            }
            if show_spec.is_some() {
                out.extend_from_slice(e.name);
                if is_tree_mode(e.mode) {
                    out.push(b'/');
                }
                out.push(b'\n');
            } else {
                out.extend_from_slice(canon_mode_type_prefix(canon_git_mode(e.mode))?);
                out.extend_from_slice(&format_hex_oid(&e.oid));
                out.push(b'\t');
                out.extend_from_slice(e.name);
                out.push(b'\n');
            }
        }
        Some(out)
    }

    pub fn render_ls_tree(&self, root_oid: &Oid20, opts: LsTreeOpts) -> Option<Vec<u8>> {
        let (mut out, mut prefix, mut count) =
            (Vec::with_capacity(512), Vec::with_capacity(128), 0usize);
        self.render_ls_tree_depth(root_oid, opts, 0, &mut prefix, &mut count, &mut out)?;
        Some(out)
    }

    fn render_ls_tree_depth(
        &self,
        tree_oid: &Oid20,
        opts: LsTreeOpts,
        depth: usize,
        prefix: &mut Vec<u8>,
        count: &mut usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        if depth > MAX_TREE_DEPTH {
            return None;
        }
        if *tree_oid == EMPTY_TREE_OID {
            return Some(());
        }
        let tree_bytes = self.read_tree(tree_oid)?;
        let term = if opts.nul_term { b'\0' } else { b'\n' };
        let mut it = TreeIter { buf: &tree_bytes, pos: 0 };
        while let Some(e) = it.next_entry().ok()? {
            if e.name.is_empty()
                || e.name.contains(&b'/')
                || (!opts.nul_term
                    && e.name
                        .iter()
                        .any(|&b| !(0x20..0x7f).contains(&b) || b == b'\\' || b == b'"'))
            {
                return None;
            }
            let cm = canon_git_mode(e.mode);
            let is_tree = cm == 0o040000;
            let mode_type = canon_mode_type_prefix(cm)?;
            let should_emit = if is_tree {
                !opts.recurse || opts.only_trees || opts.show_trees_on_recurse
            } else if cm == 0o160000 {
                true
            } else {
                !opts.only_trees
            };
            if should_emit {
                *count += 1;
                if *count > opts.max_entries {
                    return None;
                }
                if !opts.name_only {
                    out.extend_from_slice(mode_type);
                    out.extend_from_slice(&format_hex_oid(&e.oid));
                    out.push(b'\t');
                }
                out.extend_from_slice(prefix);
                out.extend_from_slice(e.name);
                out.push(term);
            }
            if is_tree && opts.recurse {
                let saved = prefix.len();
                prefix.extend_from_slice(e.name);
                prefix.push(b'/');
                self.render_ls_tree_depth(&e.oid, opts, depth + 1, prefix, count, out)?;
                prefix.truncate(saved);
            }
        }
        Some(())
    }

    pub fn subtrees_treesame_canonical(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
    ) -> Option<bool> {
        self.subtrees_treesame_depth(old_t, new_t, 0)
    }

    fn subtrees_treesame_depth(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        depth: usize,
    ) -> Option<bool> {
        if depth > MAX_TREE_DEPTH {
            return None;
        }
        let o1 = old_t.filter(|&&o| o != EMPTY_TREE_OID);
        let o2 = new_t.filter(|&&o| o != EMPTY_TREE_OID);
        if o1 == o2 {
            return Some(true);
        }
        let old_b = if let Some(o) = o1 { Some(self.read_tree(o)?) } else { None };
        let new_b = if let Some(o) = o2 { Some(self.read_tree(o)?) } else { None };
        let mut it_a = TreeIter { buf: old_b.as_deref().map_or(&[], Vec::as_slice), pos: 0 };
        let mut it_b = TreeIter { buf: new_b.as_deref().map_or(&[], Vec::as_slice), pos: 0 };
        let (mut cur_a, mut cur_b) = (it_a.next_entry().ok()?, it_b.next_entry().ok()?);
        loop {
            let ord = match (&cur_a, &cur_b) {
                (Some(a), Some(b)) => {
                    git_tree_name_cmp(a.name, is_tree_mode(a.mode), b.name, is_tree_mode(b.mode))
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return Some(true),
            };
            match ord {
                Ordering::Less => {
                    let a = cur_a.take().unwrap();
                    if !is_tree_mode(a.mode)
                        || !self.subtrees_treesame_depth(Some(&a.oid), None, depth + 1)?
                    {
                        return Some(false);
                    }
                    cur_a = it_a.next_entry().ok()?;
                }
                Ordering::Greater => {
                    let b = cur_b.take().unwrap();
                    if !is_tree_mode(b.mode)
                        || !self.subtrees_treesame_depth(None, Some(&b.oid), depth + 1)?
                    {
                        return Some(false);
                    }
                    cur_b = it_b.next_entry().ok()?;
                }
                Ordering::Equal => {
                    let (a, b) = (cur_a.take().unwrap(), cur_b.take().unwrap());
                    if a.oid != b.oid || a.mode != b.mode {
                        if is_tree_mode(a.mode) && is_tree_mode(b.mode) {
                            if !self.subtrees_treesame_depth(
                                Some(&a.oid),
                                Some(&b.oid),
                                depth + 1,
                            )? {
                                return Some(false);
                            }
                        } else {
                            return Some(false);
                        }
                    }
                    cur_a = it_a.next_entry().ok()?;
                    cur_b = it_b.next_entry().ok()?;
                }
            }
        }
    }

    fn subtree_may_intersect(sub_path: &[u8], exact_paths: Option<&[(Vec<u8>, bool)]>) -> bool {
        let Some(eps) = exact_paths else { return true };
        eps.iter().any(|(ep, _)| {
            sub_path == ep.as_slice()
                || (ep.starts_with(sub_path) && ep.get(sub_path.len()) == Some(&b'/'))
                || (sub_path.starts_with(ep) && sub_path.get(ep.len()) == Some(&b'/'))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_trees_depth(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        depth: usize,
        max_files: usize,
        exact_paths: Option<&[(Vec<u8>, bool)]>,
        path_buf: &mut Vec<u8>,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        if depth > MAX_TREE_DEPTH || out.len() > max_files {
            return TreeDiffOutcome::Saturated;
        }
        if old_t == new_t {
            return TreeDiffOutcome::Ok;
        }
        let old_b = match old_t.filter(|&&o| o != EMPTY_TREE_OID) {
            Some(o) => match self.read_tree(o) {
                Some(b) => Some(b),
                None => return TreeDiffOutcome::MissingObject,
            },
            None => None,
        };
        let new_b = match new_t.filter(|&&o| o != EMPTY_TREE_OID) {
            Some(o) => match self.read_tree(o) {
                Some(b) => Some(b),
                None => return TreeDiffOutcome::MissingObject,
            },
            None => None,
        };

        let mut it_a = TreeIter { buf: old_b.as_deref().map_or(&[], Vec::as_slice), pos: 0 };
        let mut it_b = TreeIter { buf: new_b.as_deref().map_or(&[], Vec::as_slice), pos: 0 };
        let (Ok(mut cur_a), Ok(mut cur_b)) = (it_a.next_entry(), it_b.next_entry()) else {
            return TreeDiffOutcome::MissingObject;
        };

        loop {
            if out.len() > max_files {
                return TreeDiffOutcome::Saturated;
            }
            let ord = match (&cur_a, &cur_b) {
                (Some(a), Some(b)) => {
                    git_tree_name_cmp(a.name, is_tree_mode(a.mode), b.name, is_tree_mode(b.mode))
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return TreeDiffOutcome::Ok,
            };
            match ord {
                Ordering::Less => {
                    let a = cur_a.take().unwrap();
                    let r = self.emit_one_side(
                        &a,
                        false,
                        depth + 1,
                        max_files,
                        exact_paths,
                        path_buf,
                        out,
                    );
                    if r != TreeDiffOutcome::Ok {
                        return r;
                    }
                    let Ok(n) = it_a.next_entry() else { return TreeDiffOutcome::MissingObject };
                    cur_a = n;
                }
                Ordering::Greater => {
                    let b = cur_b.take().unwrap();
                    let r = self.emit_one_side(
                        &b,
                        true,
                        depth + 1,
                        max_files,
                        exact_paths,
                        path_buf,
                        out,
                    );
                    if r != TreeDiffOutcome::Ok {
                        return r;
                    }
                    let Ok(n) = it_b.next_entry() else { return TreeDiffOutcome::MissingObject };
                    cur_b = n;
                }
                Ordering::Equal => {
                    let (a, b) = (cur_a.take().unwrap(), cur_b.take().unwrap());
                    if a.oid != b.oid || a.mode != b.mode {
                        match (is_tree_mode(a.mode), is_tree_mode(b.mode)) {
                            (true, true) => {
                                let saved = push_path_comp(path_buf, a.name);
                                let r = if Self::subtree_may_intersect(path_buf, exact_paths) {
                                    self.diff_trees_depth(
                                        Some(&a.oid),
                                        Some(&b.oid),
                                        depth + 1,
                                        max_files,
                                        exact_paths,
                                        path_buf,
                                        out,
                                    )
                                } else {
                                    TreeDiffOutcome::Ok
                                };
                                path_buf.truncate(saved);
                                if r != TreeDiffOutcome::Ok {
                                    return r;
                                }
                            }
                            (false, false) => {
                                let saved = push_path_comp(path_buf, a.name);
                                if Self::subtree_may_intersect(path_buf, exact_paths) {
                                    out.push(PathFileChange {
                                        path: path_buf.clone(),
                                        change: FileChange::Modified {
                                            old_mode: a.mode,
                                            new_mode: b.mode,
                                            old_oid: a.oid,
                                            new_oid: b.oid,
                                        },
                                    });
                                }
                                path_buf.truncate(saved);
                                if out.len() > max_files {
                                    return TreeDiffOutcome::Saturated;
                                }
                            }
                            _ => {
                                let r1 = self.emit_one_side(
                                    &a,
                                    false,
                                    depth + 1,
                                    max_files,
                                    exact_paths,
                                    path_buf,
                                    out,
                                );
                                if r1 != TreeDiffOutcome::Ok {
                                    return r1;
                                }
                                let r2 = self.emit_one_side(
                                    &b,
                                    true,
                                    depth + 1,
                                    max_files,
                                    exact_paths,
                                    path_buf,
                                    out,
                                );
                                if r2 != TreeDiffOutcome::Ok {
                                    return r2;
                                }
                            }
                        }
                    }
                    let (Ok(na), Ok(nb)) = (it_a.next_entry(), it_b.next_entry()) else {
                        return TreeDiffOutcome::MissingObject;
                    };
                    (cur_a, cur_b) = (na, nb);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_one_side(
        &self,
        e: &TreeEntry<'_>,
        added: bool,
        depth: usize,
        max_files: usize,
        exact_paths: Option<&[(Vec<u8>, bool)]>,
        path_buf: &mut Vec<u8>,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        let saved = push_path_comp(path_buf, e.name);
        let r = if !Self::subtree_may_intersect(path_buf, exact_paths) {
            TreeDiffOutcome::Ok
        } else if is_tree_mode(e.mode) {
            if added {
                self.diff_trees_depth(
                    None,
                    Some(&e.oid),
                    depth,
                    max_files,
                    exact_paths,
                    path_buf,
                    out,
                )
            } else {
                self.diff_trees_depth(
                    Some(&e.oid),
                    None,
                    depth,
                    max_files,
                    exact_paths,
                    path_buf,
                    out,
                )
            }
        } else {
            out.push(PathFileChange {
                path: path_buf.clone(),
                change: if added {
                    FileChange::Added { mode: e.mode, new_oid: e.oid }
                } else {
                    FileChange::Deleted { mode: e.mode, old_oid: e.oid }
                },
            });
            if out.len() > max_files { TreeDiffOutcome::Saturated } else { TreeDiffOutcome::Ok }
        };
        path_buf.truncate(saved);
        r
    }
}
